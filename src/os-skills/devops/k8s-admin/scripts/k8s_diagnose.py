#!/usr/bin/env python3
"""Read-only-first operational diagnostics CLI for Kubernetes clusters.

Zero third-party dependencies (Python 3.8+ standard library only).
Uses strictly read-only kubectl verbs with shell=False, strict identifier
validation, kubeconfig safety checks, bounded I/O and timeouts, and
linear-time secret/token/cookie redaction across every subcommand.
"""

from __future__ import annotations

import argparse
import collections
import json
import os
import re
import selectors
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

EXIT_OK = 0
EXIT_FAIL = 1
EXIT_USAGE = 2
EXIT_WARN = 3

DEFAULT_TIMEOUT_SEC = 15
MIN_TIMEOUT_SEC = 1
MAX_TIMEOUT_SEC = 120
DEFAULT_TAIL_LINES = 200
MAX_TAIL_LINES = 5000
DEFAULT_EVENT_LIMIT = 50
MAX_EVENT_LIMIT = 500
DEFAULT_MAX_SAMPLES = 20
MAX_SAMPLES_CAP = 100
DEFAULT_RESTART_THRESHOLD = 5
MAX_RESTART_THRESHOLD = 10000
MAX_OUTPUT_BYTES = 16 * 1024 * 1024  # 16 MiB cap on subprocess output
MAX_SAMPLE_LINE_CHARS = 300

SEVERITY_ORDER = {"critical": 0, "warning": 1, "info": 2}

# Strict Kubernetes identifier validators (reject option injection, control chars, shell metachars)
DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?$")
RESOURCE_NAME_RE = re.compile(r"^[a-z0-9](?:[-a-z0-9.]{0,251}[a-z0-9])?$")
CONTEXT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/@-]{0,252}$")
LABEL_SELECTOR_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_./,=!:() -]{0,511}$")
SINCE_DURATION_RE = re.compile(r"^[1-9][0-9]{0,5}[smh]$")
CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
SHELL_META_RE = re.compile(r"[;&|`$<>'\"\\]")

SENSITIVE_ENV_KEY_RE = re.compile(
    r"(?i)(?:^|_|-)(?:password|passwd|pwd|secret|token|apikey|api_key|access_key|"
    r"private_key|client_secret|auth|credential|creds|cookie|session_key|dsn|"
    r"connection_string|signing_key|encryption_key)(?:$|_|-)"
)

# Linear-time redaction patterns (avoid nested quantifiers / catastrophic backtracking)
PEM_BEGIN_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]{0,40}PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----"
)
PEM_END_RE = re.compile(
    r"-----END (?:[A-Z0-9 ]{0,40}PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----"
)
AUTH_HEADER_RE = re.compile(
    r'(?i)\b((?:Proxy-)?Authorization["\']?\s*:\s*["\']?(?:Bearer|Basic|Token|Digest)\s+)'
    r'(?:"(?:\\.|[^"\\\r\n])*"|\'(?:\\.|[^\'\\\r\n])*\'|[^\s,;"\'\r\n]+)'
)
STANDALONE_AUTH_RE = re.compile(
    r'(?i)\b(?:(Bearer)\s+(?:"(?:\\.|[^"\\\r\n])*"|\'(?:\\.|[^\'\\\r\n])*\'|[^\s,;"\'\r\n]{3,})|'
    r'(Basic)\s+(?:"(?:\\.|[^"\\\r\n])*"|\'(?:\\.|[^\'\\\r\n])*\'|[A-Za-z0-9._~+/=-]{8,}))'
)
COOKIE_HEADER_RE = re.compile(
    r'(?i)\b((?:Set-)?Cookie["\']?\s*:\s*)(?:"((?:\\.|[^"\\\r\n])*)"|\'((?:\\.|[^\'\\\r\n])*)\'|([^\r\n]+))'
)
COOKIE_PAIR_RE = re.compile(
    r'([A-Za-z0-9_.-]+)(=)(?:\\"(?:[^"\\\r\n]|\\.)*\\"|"(?:\\.|[^"\\\r\n])*"|\'(?:\\.|[^\'\\\r\n])*\'|[^;\r\n]*)'
)
COOKIE_SAFE_ATTRS = frozenset(
    {"path", "domain", "max-age", "expires", "samesite", "priority", "partitioned"}
)
URL_CRED_RE = re.compile(
    r"(?i)\b((?:https?|postgres(?:ql)?|mysql|mariadb|rediss?|mongodb(?:\+srv)?|amqps?|s?ftp|ldaps?)://[^:@/\s\r\n]+:)([^@/\s\r\n]+)(@)"
)
JWT_RE = re.compile(
    r"(?<![A-Za-z0-9_-])ey[A-Za-z0-9_-]{8,}\.ey[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-])"
)
KUBECONFIG_SECRET_FIELD_RE = re.compile(
    r'(?i)\b(client-key-data|client-certificate-data|certificate-authority-data|'
    r'id-token|refresh-token|client-secret|access-token)(["\']?\s*[:=]\s*)'
    r'(?:"(?:\\.|[^"\\\r\n])*"|\'(?:\\.|[^\'\\\r\n])*\'|[^\s,;}\]\r\n]+)'
)
GENERIC_KV_SECRET_RE = re.compile(
    r'(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|'
    r'private[_-]?key|client[_-]?secret|session[_-]?id|auth[_-]?token)(["\']?\s*[:=]\s*)'
    r'(?:"(?:\\.|[^"\\\r\n])*"|\'(?:\\.|[^\'\\\r\n])*\'|[^\s,;}\]\r\n]+)'
)
QUERY_SECRET_RE = re.compile(
    r"(?i)([?&](?:token|access_token|refresh_token|id_token|api_key|apikey|key|"
    r"secret|password|passwd|pwd|sig|signature|code|auth|session)=)[^&\s\"'\r\n]+"
)

IMAGE_PULL_REASONS = frozenset(
    {"ImagePullBackOff", "ErrImagePull", "InvalidImageName", "RegistryUnavailable"}
)
CREATE_CONTAINER_ERROR_REASONS = frozenset(
    {
        "CreateContainerConfigError",
        "CreateContainerError",
        "RunContainerError",
        "StartError",
    }
)

# Log triage signatures (strictly linear time: plain substrings / simple anchored terms)
LOG_CATEGORY_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("oom_or_killed", re.compile(r"(?i)\b(?:out of memory|oom[- ]?kill|cannot allocate memory|killed)\b")),
    ("connection_refused", re.compile(r"(?i)\b(?:connection refused|econnrefused|dial tcp [^ \n]{1,120}: connect: connection refused)\b")),
    ("timeout", re.compile(r"(?i)\b(?:timed? ?out|context deadline exceeded|i/o timeout|etimedout)\b")),
    ("dns_failure", re.compile(r"(?i)\b(?:no such host|nxdomain|temporary failure in name resolution|servfail|lookup [^ \n]{1,120}:)\b")),
    ("auth_or_rbac", re.compile(r"(?i)\b(?:permission denied|unauthorized|forbidden|401|403|access denied)\b")),
    ("panic_or_exception", re.compile(r"(?i)\b(?:panic:|traceback \(most recent call last\)|fatal error|unhandled exception|segmentation fault)\b")),
    ("disk_full", re.compile(r"(?i)\b(?:no space left on device|disk full|enospc|read-only file system)\b")),
    ("tls_error", re.compile(r"(?i)\b(?:x509:|certificate has expired|tls handshake|bad certificate|unknown authority)\b")),
)


class ValidationError(ValueError):
    """Raised when CLI input fails strict Kubernetes/security validation."""


class KubeconfigSecurityError(RuntimeError):
    """Raised when a kubeconfig path fails safety checks (symlink/world-writable)."""

    def __init__(self, message: str, path: str, reason: str) -> None:
        super().__init__(message)
        self.path = path
        self.reason = reason


def redact_pem_private_keys(text: str) -> str:
    """Strictly O(N) forward scanner redacting closed and truncated PEM/PGP private keys."""
    if not text or "-----BEGIN " not in text:
        return text
    parts: List[str] = []
    pos = 0
    length = len(text)
    while pos < length:
        begin_m = PEM_BEGIN_RE.search(text, pos)
        if begin_m is None:
            parts.append(text[pos:])
            break
        parts.append(text[pos : begin_m.start()])
        parts.append("[REDACTED_PRIVATE_KEY]")
        end_m = PEM_END_RE.search(text, begin_m.end())
        if end_m is None:
            # Unterminated/truncated private key block: consume rest of text in O(1)
            break
        pos = end_m.end()
    return "".join(parts)


def _redact_cookie_header(match: re.Match[str]) -> str:
    prefix = match.group(1)
    dq_body = match.group(2)
    sq_body = match.group(3)
    raw_body = match.group(4)

    def _replace_pair(pair_match: re.Match[str]) -> str:
        key = pair_match.group(1)
        if key.lower() in COOKIE_SAFE_ATTRS:
            return pair_match.group(0)
        return f"{key}=[REDACTED]"

    if dq_body is not None:
        return f'{prefix}"{COOKIE_PAIR_RE.sub(_replace_pair, dq_body)}"'
    if sq_body is not None:
        return f"{prefix}'{COOKIE_PAIR_RE.sub(_replace_pair, sq_body)}'"
    return prefix + COOKIE_PAIR_RE.sub(_replace_pair, raw_body or "")


def redact_text(text: str) -> str:
    """Redact credentials, tokens, cookies, private keys, and URL passwords in linear time."""
    if not text:
        return text
    out = redact_pem_private_keys(text)
    out = URL_CRED_RE.sub(r"\1[REDACTED]\3", out)
    out = AUTH_HEADER_RE.sub(r"\1[REDACTED]", out)
    out = COOKIE_HEADER_RE.sub(_redact_cookie_header, out)
    out = STANDALONE_AUTH_RE.sub(
        lambda m: f"{m.group(1) or m.group(2)} [REDACTED]", out
    )
    out = KUBECONFIG_SECRET_FIELD_RE.sub(r"\1\2[REDACTED]", out)
    out = QUERY_SECRET_RE.sub(r"\1[REDACTED]", out)
    out = JWT_RE.sub("[REDACTED_JWT]", out)
    out = GENERIC_KV_SECRET_RE.sub(r"\1\2[REDACTED]", out)
    return out


def truncate_line(text: str, limit: int = MAX_SAMPLE_LINE_CHARS) -> str:
    cleaned = text.replace("\r", "").strip()
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[: max(0, limit - 3)] + "..."


def make_finding(
    severity: str,
    code: str,
    message: str,
    remediation: str,
    resource: Optional[str] = None,
) -> Dict[str, Any]:
    finding: Dict[str, Any] = {
        "severity": severity,
        "code": code,
        "message": redact_text(message),
        "remediation": remediation,
    }
    if resource:
        finding["resource"] = resource
    return finding


def sort_findings(findings: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(
        findings,
        key=lambda item: (
            SEVERITY_ORDER.get(item.get("severity", "info"), 99),
            item.get("code", ""),
            item.get("resource", ""),
        ),
    )


def compute_status(findings: Sequence[Dict[str, Any]], hard_error: bool = False) -> Tuple[bool, str, int]:
    """Return (ok, status_str, exit_code) from findings and error flag."""
    if hard_error or any(f.get("severity") == "critical" for f in findings):
        return False, "fail", EXIT_FAIL
    if any(f.get("severity") == "warning" for f in findings):
        return True, "warn", EXIT_WARN
    return True, "ok", EXIT_OK


# --- Strict Validators ---

def _reject_common_unsafe(value: str, field: str) -> str:
    if not value or not value.strip():
        raise ValidationError(f"{field} must not be empty")
    if value != value.strip():
        raise ValidationError(f"{field} must not have leading or trailing whitespace")
    if CONTROL_CHAR_RE.search(value):
        raise ValidationError(f"{field} contains forbidden control characters")
    if value.startswith("-"):
        raise ValidationError(f"{field} must not start with '-' (option injection rejected)")
    return value


def validate_dns_label(value: str, field: str) -> str:
    _reject_common_unsafe(value, field)
    if not DNS_LABEL_RE.match(value):
        raise ValidationError(
            f"invalid {field} {value!r}: must be a lowercase RFC 1123 DNS label"
        )
    return value


def validate_resource_name(value: str, field: str) -> str:
    _reject_common_unsafe(value, field)
    if ".." in value:
        raise ValidationError(f"invalid {field} {value!r}: path traversal sequence rejected")
    if not RESOURCE_NAME_RE.match(value):
        raise ValidationError(
            f"invalid {field} {value!r}: must be a valid Kubernetes resource name"
        )
    return value


def validate_context_name(value: str) -> str:
    _reject_common_unsafe(value, "--context")
    if ".." in value or SHELL_META_RE.search(value):
        raise ValidationError(f"invalid --context {value!r}: forbidden characters")
    if not CONTEXT_NAME_RE.match(value):
        raise ValidationError(f"invalid --context {value!r}: unsupported context characters")
    return value


def validate_label_selector(value: str) -> str:
    _reject_common_unsafe(value, "--selector")
    if SHELL_META_RE.search(value) or ".." in value:
        raise ValidationError(f"invalid --selector {value!r}: forbidden shell metacharacters")
    if not LABEL_SELECTOR_RE.match(value):
        raise ValidationError(f"invalid --selector {value!r}: unsupported selector syntax")
    return value


def validate_since(value: str) -> str:
    _reject_common_unsafe(value, "--since")
    if not SINCE_DURATION_RE.match(value):
        raise ValidationError(
            f"invalid --since {value!r}: expected positive duration like 30m, 2h, or 120s"
        )
    return value


def validate_bounded_int(value: int, field: str, min_val: int, max_val: int) -> int:
    if value < min_val or value > max_val:
        raise ValidationError(f"{field} must be between {min_val} and {max_val}, got {value}")
    return value


def validate_kubectl_bin(value: str) -> str:
    _reject_common_unsafe(value, "--kubectl-bin")
    if SHELL_META_RE.search(value):
        raise ValidationError(f"invalid --kubectl-bin {value!r}: forbidden characters")
    if ".." in Path(value).parts:
        raise ValidationError(f"invalid --kubectl-bin {value!r}: path traversal rejected")
    return value


def audit_kubeconfig_path(raw_path: str, *, from_env: bool = False) -> Tuple[str, List[Dict[str, Any]]]:
    """Validate kubeconfig path safety without EVER opening or reading its contents.

    Rejects option injection, control chars, '..' traversal, symlinks, non-regular
    files, and world-writable files. Emits a warning if group/world-readable.
    """
    label = "KUBECONFIG" if from_env else "--kubeconfig"
    if not raw_path or not raw_path.strip():
        raise ValidationError(f"{label} must not be empty")
    if CONTROL_CHAR_RE.search(raw_path):
        raise ValidationError(f"{label} contains forbidden control characters")
    if raw_path.startswith("-"):
        raise ValidationError(f"{label} must not start with '-' (option injection rejected)")
    path_obj = Path(raw_path)
    if ".." in path_obj.parts:
        raise ValidationError(f"{label} must not contain '..' path traversal segments")

    try:
        st = os.lstat(raw_path)
    except FileNotFoundError as exc:
        raise KubeconfigSecurityError(
            f"kubeconfig path does not exist: {raw_path}", raw_path, "missing"
        ) from exc
    except OSError as exc:
        raise KubeconfigSecurityError(
            f"cannot inspect kubeconfig path {raw_path}: {exc}", raw_path, "stat_error"
        ) from exc

    mode = stat.S_IMODE(st.st_mode)
    if stat.S_ISLNK(st.st_mode):
        raise KubeconfigSecurityError(
            f"refusing symlinked kubeconfig path: {raw_path}", raw_path, "symlink"
        )
    if not stat.S_ISREG(st.st_mode):
        raise KubeconfigSecurityError(
            f"refusing non-regular kubeconfig path: {raw_path}", raw_path, "not_regular_file"
        )
    if mode & stat.S_IWOTH:
        raise KubeconfigSecurityError(
            f"refusing world-writable kubeconfig ({oct(mode)}): {raw_path}",
            raw_path,
            "world_writable",
        )

    findings: List[Dict[str, Any]] = []
    if hasattr(os, "getuid"):
        current_uid = os.getuid()
        if current_uid != 0 and st.st_uid != current_uid:
            findings.append(
                make_finding(
                    "warning",
                    "KUBECONFIG_OWNER_MISMATCH",
                    f"kubeconfig {raw_path} is owned by uid {st.st_uid}, not current uid {current_uid}",
                    "Use a kubeconfig file owned by your own user account with mode 0600.",
                    resource=raw_path,
                )
            )
    if mode & (stat.S_IRWXG | stat.S_IRWXO):
        findings.append(
            make_finding(
                "warning",
                "KUBECONFIG_PERMISSIVE",
                f"kubeconfig {raw_path} has permissive mode {oct(mode)} (expected 0o600)",
                f"Restrict permissions with: chmod 600 {raw_path}",
                resource=raw_path,
            )
        )
    return raw_path, findings


def resolve_kubeconfig_audit(cli_kubeconfig: Optional[str]) -> Tuple[Optional[str], List[Dict[str, Any]]]:
    """Validate explicit --kubeconfig or KUBECONFIG env entries."""
    if cli_kubeconfig is not None:
        validated, findings = audit_kubeconfig_path(cli_kubeconfig, from_env=False)
        return validated, findings

    env_kc = os.environ.get("KUBECONFIG", "")
    if not env_kc:
        return None, []

    findings: List[Dict[str, Any]] = []
    for entry in env_kc.split(os.pathsep):
        if not entry:
            continue
        # Only audit existing entries from env; if explicitly symlink or world-writable, fail closed
        if os.path.lexists(entry):
            _, entry_findings = audit_kubeconfig_path(entry, from_env=True)
            findings.extend(entry_findings)
    return None, findings


# --- Subprocess Runner (Zero shell=True, Bounded Output, LC_ALL=C) ---

class KubectlRunner:
    """Safe, read-only kubectl command runner."""

    def __init__(
        self,
        kubectl_bin: str = "kubectl",
        context: Optional[str] = None,
        kubeconfig: Optional[str] = None,
        timeout_sec: int = DEFAULT_TIMEOUT_SEC,
    ) -> None:
        self.kubectl_bin = kubectl_bin
        self.context = context
        self.kubeconfig = kubeconfig
        self.timeout_sec = timeout_sec

    def _base_argv(self, include_request_timeout: bool = True) -> List[str]:
        argv = [self.kubectl_bin]
        if self.kubeconfig:
            argv.append(f"--kubeconfig={self.kubeconfig}")
        if self.context:
            argv.append(f"--context={self.context}")
        if include_request_timeout:
            argv.append(f"--request-timeout={self.timeout_sec}s")
        return argv

    def run(
        self,
        sub_args: Sequence[str],
        *,
        include_request_timeout: bool = True,
    ) -> Dict[str, Any]:
        argv = self._base_argv(include_request_timeout=include_request_timeout) + list(sub_args)
        env = dict(os.environ)
        env["LC_ALL"] = "C"
        env["LANG"] = "C"
        env["NO_COLOR"] = "1"
        try:
            proc = subprocess.Popen(
                argv,
                shell=False,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
            )
        except FileNotFoundError:
            return {
                "ok": False,
                "returncode": 127,
                "error_code": "KUBECTL_MISSING",
                "error": f"kubectl binary not found: {self.kubectl_bin}",
                "stdout": "",
                "stderr": "",
                "truncated": False,
            }
        except PermissionError:
            return {
                "ok": False,
                "returncode": 126,
                "error_code": "KUBECTL_EXEC_ERROR",
                "error": f"kubectl binary is not executable: {self.kubectl_bin}",
                "stdout": "",
                "stderr": "",
                "truncated": False,
            }
        except OSError as exc:
            return {
                "ok": False,
                "returncode": 1,
                "error_code": "KUBECTL_EXEC_ERROR",
                "error": f"failed to invoke kubectl: {exc}",
                "stdout": "",
                "stderr": "",
                "truncated": False,
            }

        cap = MAX_OUTPUT_BYTES
        out_buf = bytearray()
        err_buf = bytearray()
        out_truncated = False
        err_truncated = False
        timed_out = False
        deadline = time.monotonic() + self.timeout_sec
        sel = selectors.DefaultSelector()

        try:
            assert proc.stdout is not None and proc.stderr is not None
            os.set_blocking(proc.stdout.fileno(), False)
            os.set_blocking(proc.stderr.fileno(), False)
            sel.register(proc.stdout, selectors.EVENT_READ, "stdout")
            sel.register(proc.stderr, selectors.EVENT_READ, "stderr")

            while sel.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    break
                events = sel.select(timeout=min(remaining, 0.2))
                for key, _ in events:
                    stream = key.fileobj
                    tag = key.data
                    try:
                        chunk = os.read(stream.fileno(), 65536)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        sel.unregister(stream)
                        continue
                    buf = out_buf if tag == "stdout" else err_buf
                    allow = (cap + 1) - len(buf)
                    if allow > 0:
                        buf.extend(chunk[:allow])
                    if len(buf) > cap:
                        if tag == "stdout":
                            out_truncated = True
                        else:
                            err_truncated = True
                        break
                if out_truncated or err_truncated:
                    break

            if timed_out or out_truncated or err_truncated:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass
            else:
                remaining = max(0.05, deadline - time.monotonic())
                try:
                    proc.wait(timeout=remaining)
                except subprocess.TimeoutExpired:
                    timed_out = True
                    try:
                        proc.kill()
                    except ProcessLookupError:
                        pass
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        pass
        finally:
            sel.close()
            if proc.stdout is not None:
                proc.stdout.close()
            if proc.stderr is not None:
                proc.stderr.close()

        if timed_out:
            return {
                "ok": False,
                "returncode": 124,
                "error_code": "KUBECTL_TIMEOUT",
                "error": f"kubectl command timed out after {self.timeout_sec}s",
                "stdout": "",
                "stderr": "",
                "truncated": False,
            }

        truncated = out_truncated or len(out_buf) > cap
        raw_out = bytes(out_buf[:cap])
        raw_err = bytes(err_buf[:cap])

        stdout_text = raw_out.decode("utf-8", errors="replace")
        stderr_text = redact_text(raw_err.decode("utf-8", errors="replace").strip())

        # If we intentionally killed the child after hitting our stdout safety cap
        # with no stderr error, return the bounded prefix with truncated=True.
        if out_truncated and not err_truncated and not stderr_text:
            return {
                "ok": True,
                "returncode": 0,
                "error_code": None,
                "error": None,
                "stdout": stdout_text,
                "stderr": "",
                "truncated": True,
            }

        if proc.returncode != 0:
            code = "CLUSTER_UNREACHABLE"
            lower_err = stderr_text.lower()
            if "a container name must be specified" in lower_err or "choose one of:" in lower_err:
                code = "LOG_CONTAINER_REQUIRED"
            elif (
                "is waiting to start" in lower_err
                or "containercreating" in lower_err
                or "podinitializing" in lower_err
            ):
                code = "LOG_CONTAINER_WAITING"
            elif "previous terminated container" in lower_err:
                code = "LOG_NO_PREVIOUS"
            elif "forbidden" in lower_err or "cannot list" in lower_err or "cannot get" in lower_err:
                code = "KUBECTL_RBAC_FORBIDDEN"
            elif "not found" in lower_err or "notfound" in lower_err:
                code = "RESOURCE_NOT_FOUND"
            return {
                "ok": False,
                "returncode": proc.returncode,
                "error_code": code,
                "error": stderr_text or f"kubectl exited with status {proc.returncode}",
                "stdout": stdout_text,
                "stderr": stderr_text,
                "truncated": truncated,
            }

        return {
            "ok": True,
            "returncode": 0,
            "error_code": None,
            "error": None,
            "stdout": stdout_text,
            "stderr": stderr_text,
            "truncated": truncated,
        }

    def get_json(self, sub_args: Sequence[str]) -> Tuple[bool, Optional[Dict[str, Any]], Dict[str, Any]]:
        res = self.run(sub_args)
        if not res["ok"]:
            return False, None, res
        if res["truncated"]:
            res["ok"] = False
            res["error_code"] = "OUTPUT_TRUNCATED"
            res["error"] = f"kubectl JSON output exceeded {MAX_OUTPUT_BYTES} byte safety cap"
            return False, None, res
        try:
            parsed = json.loads(res["stdout"]) if res["stdout"].strip() else {}
        except json.JSONDecodeError as exc:
            res["ok"] = False
            res["error_code"] = "INVALID_JSON"
            res["error"] = f"failed to parse kubectl JSON output: {exc}"
            return False, None, res
        if not isinstance(parsed, dict):
            res["ok"] = False
            res["error_code"] = "INVALID_JSON"
            res["error"] = "unexpected non-object JSON payload from kubectl"
            return False, None, res
        return True, parsed, res


def _scope_args(namespace: Optional[str], all_namespaces: bool) -> List[str]:
    if all_namespaces:
        return ["--all-namespaces"]
    if namespace:
        return [f"--namespace={namespace}"]
    return []


def _kubectl_error_finding(res: Dict[str, Any], resource: str) -> Dict[str, Any]:
    code = res.get("error_code") or "KUBECTL_ERROR"
    msg = res.get("error") or "kubectl command failed"
    remediation_map = {
        "KUBECTL_MISSING": "Install kubectl or specify its path with --kubectl-bin.",
        "KUBECTL_TIMEOUT": "Check API server reachability or increase --timeout.",
        "KUBECTL_RBAC_FORBIDDEN": "Verify least-privilege read RBAC via `kubectl auth can-i`.",
        "RESOURCE_NOT_FOUND": "Verify target resource name and --namespace.",
        "CLUSTER_UNREACHABLE": "Verify cluster connectivity, kubeconfig context, and API server health.",
        "LOG_CONTAINER_REQUIRED": "Pod has multiple containers; specify target container with --container <name>.",
        "LOG_CONTAINER_WAITING": "Container is still waiting to start; inspect pod events or pass --previous if it crashed earlier.",
        "LOG_NO_PREVIOUS": "No previous terminated container found; re-run without --previous for current container logs.",
    }
    return make_finding(
        "critical",
        code,
        msg,
        remediation_map.get(code, "Inspect kubectl connectivity and cluster state."),
        resource=resource,
    )


# --- Spec Audit Helpers (Never Print Env Values) ---

def _image_uses_latest(image: str) -> bool:
    if not image:
        return False
    if "@sha256:" in image:
        return False
    last_segment = image.rsplit("/", 1)[-1]
    if ":" not in last_segment:
        return True
    tag = last_segment.rsplit(":", 1)[-1].lower()
    return tag == "latest"


def _audit_container_specs(
    containers: Sequence[Dict[str, Any]],
    resource: str,
    prefix: str,
    findings: List[Dict[str, Any]],
    *,
    check_probes: bool = True,
) -> None:
    missing_probes: List[str] = []
    missing_limits: List[str] = []
    latest_images: List[str] = []
    privileged_containers: List[str] = []
    plaintext_secret_envs: List[str] = []

    for container in containers:
        if not isinstance(container, dict):
            continue
        cname = str(container.get("name", "<unnamed>"))
        image = str(container.get("image", ""))
        if _image_uses_latest(image):
            latest_images.append(f"{cname} ({image})")

        if check_probes:
            if not container.get("readinessProbe") or not container.get("livenessProbe"):
                missing_probes.append(cname)

        resources = container.get("resources") or {}
        limits = resources.get("limits") or {}
        if not limits.get("memory") or not limits.get("cpu"):
            missing_limits.append(cname)

        sec_ctx = container.get("securityContext") or {}
        if sec_ctx.get("privileged") is True:
            privileged_containers.append(cname)

        # Audit literal secret env vars WITHOUT EVER reading/printing the value
        for env_entry in container.get("env") or []:
            if not isinstance(env_entry, dict):
                continue
            env_name = str(env_entry.get("name", ""))
            has_literal_value = "value" in env_entry and env_entry.get("value") not in (None, "")
            has_value_from = bool(env_entry.get("valueFrom"))
            if has_literal_value and not has_value_from and SENSITIVE_ENV_KEY_RE.search(env_name):
                plaintext_secret_envs.append(f"{cname}:{env_name}")

    if missing_probes:
        findings.append(
            make_finding(
                "warning",
                f"{prefix}_MISSING_PROBES",
                f"containers missing readinessProbe or livenessProbe: {', '.join(missing_probes)}",
                "Configure readinessProbe and livenessProbe so kubelet and Services detect unhealthy instances.",
                resource=resource,
            )
        )
    if missing_limits:
        findings.append(
            make_finding(
                "warning",
                f"{prefix}_MISSING_RESOURCE_LIMITS",
                f"containers missing CPU or memory limits: {', '.join(missing_limits)}",
                "Set resources.requests and resources.limits to prevent noisy-neighbor eviction and OOM cascades.",
                resource=resource,
            )
        )
    if latest_images:
        findings.append(
            make_finding(
                "warning",
                f"{prefix}_LATEST_IMAGE_TAG",
                f"containers use mutable ':latest' or untagged images: {', '.join(latest_images)}",
                "Pin immutable image tags or sha256 digests to ensure deterministic rollouts and rollbacks.",
                resource=resource,
            )
        )
    if privileged_containers:
        findings.append(
            make_finding(
                "warning",
                f"{prefix}_PRIVILEGED_CONTAINER",
                f"containers run with securityContext.privileged=true: {', '.join(privileged_containers)}",
                "Remove privileged mode and drop unused Linux capabilities unless strictly required.",
                resource=resource,
            )
        )
    if plaintext_secret_envs:
        findings.append(
            make_finding(
                "warning",
                f"{prefix}_PLAINTEXT_SECRET_ENV",
                f"sensitive env vars set via literal value instead of secretKeyRef: {', '.join(plaintext_secret_envs)}",
                "Migrate sensitive env vars to valueFrom.secretKeyRef or mounted Secret volumes.",
                resource=resource,
            )
        )


# --- Subcommand Implementations ---

def cmd_cluster(runner: KubectlRunner, pre_findings: List[Dict[str, Any]]) -> Tuple[Dict[str, Any], int]:
    findings: List[Dict[str, Any]] = list(pre_findings)
    hard_error = False

    ctx_res = runner.run(["config", "current-context"], include_request_timeout=False)
    current_context = ctx_res["stdout"].strip() if ctx_res["ok"] else None
    if not ctx_res["ok"]:
        if ctx_res.get("error_code") == "KUBECTL_MISSING":
            findings.append(_kubectl_error_finding(ctx_res, "cluster"))
            ok, status, rc = compute_status(findings, hard_error=True)
            return {
                "command": "cluster",
                "ok": ok,
                "status": status,
                "kubectl_bin": runner.kubectl_bin,
                "context": runner.context,
                "server_reachable": False,
                "client_version": None,
                "server_version": None,
                "findings": sort_findings(findings),
            }, rc
        if not runner.context:
            findings.append(
                make_finding(
                    "warning",
                    "CONTEXT_UNSET",
                    f"unable to determine current-context: {ctx_res.get('error', 'unknown')}",
                    "Verify active context with `kubectl config get-contexts` or pass --context.",
                    resource="kubeconfig",
                )
            )

    ok_ver, ver_data, ver_res = runner.get_json(["version", "--output=json"])
    client_ver = None
    server_ver = None
    server_reachable = False
    if ok_ver and ver_data is not None:
        client_info = ver_data.get("clientVersion") or {}
        server_info = ver_data.get("serverVersion") or {}
        client_ver = client_info.get("gitVersion")
        server_ver = server_info.get("gitVersion")
        server_reachable = bool(server_ver)
        if not server_reachable:
            hard_error = True
            findings.append(
                make_finding(
                    "critical",
                    "CLUSTER_UNREACHABLE",
                    "kubectl version returned client version only; API server did not respond",
                    "Check kubeconfig server endpoint, network connectivity, and API server status.",
                    resource="cluster",
                )
            )
    else:
        hard_error = True
        findings.append(_kubectl_error_finding(ver_res, "cluster"))

    sorted_f = sort_findings(findings)
    ok, status, rc = compute_status(sorted_f, hard_error=hard_error)
    return {
        "command": "cluster",
        "ok": ok,
        "status": status,
        "kubectl_bin": runner.kubectl_bin,
        "context": runner.context or current_context,
        "server_reachable": server_reachable,
        "client_version": client_ver,
        "server_version": server_ver,
        "findings": sorted_f,
    }, rc


def cmd_nodes(
    runner: KubectlRunner,
    pre_findings: List[Dict[str, Any]],
    selector: Optional[str] = None,
) -> Tuple[Dict[str, Any], int]:
    findings: List[Dict[str, Any]] = list(pre_findings)
    args = ["get", "nodes", "-o", "json"]
    if selector:
        args.append(f"--selector={selector}")

    ok_get, data, res = runner.get_json(args)
    if not ok_get or data is None:
        findings.append(_kubectl_error_finding(res, "nodes"))
        sorted_f = sort_findings(findings)
        ok, status, rc = compute_status(sorted_f, hard_error=True)
        return {
            "command": "nodes",
            "ok": ok,
            "status": status,
            "node_count": 0,
            "ready_count": 0,
            "unschedulable_count": 0,
            "nodes": [],
            "findings": sorted_f,
        }, rc

    items = data.get("items") or []
    nodes_out: List[Dict[str, Any]] = []
    ready_count = 0
    unschedulable_count = 0

    pressure_rules = (
        ("MemoryPressure", "NODE_MEMORY_PRESSURE", "Node is under MemoryPressure; kubelet may evict pods."),
        ("DiskPressure", "NODE_DISK_PRESSURE", "Node is under DiskPressure; inspect host disk and container/log usage."),
        ("PIDPressure", "NODE_PID_PRESSURE", "Node is under PIDPressure; inspect runaway process/thread counts."),
        ("NetworkUnavailable", "NODE_NETWORK_UNAVAILABLE", "Node reports NetworkUnavailable; inspect CNI daemon pods."),
    )

    for item in items:
        if not isinstance(item, dict):
            continue
        meta = item.get("metadata") or {}
        spec = item.get("spec") or {}
        status_obj = item.get("status") or {}
        name = str(meta.get("name", "<unknown>"))
        unschedulable = bool(spec.get("unschedulable", False))
        if unschedulable:
            unschedulable_count += 1
            findings.append(
                make_finding(
                    "warning",
                    "NODE_UNSCHEDULABLE",
                    f"node {name} is cordoned (spec.unschedulable=true)",
                    "Confirm maintenance status before uncordoning with explicit user approval.",
                    resource=f"node/{name}",
                )
            )

        conditions = {
            str(c.get("type")): c
            for c in (status_obj.get("conditions") or [])
            if isinstance(c, dict) and c.get("type")
        }
        ready_cond = conditions.get("Ready") or {}
        ready_status = str(ready_cond.get("status", "Unknown"))
        is_ready = ready_status == "True"
        if is_ready:
            ready_count += 1
        else:
            reason = str(ready_cond.get("reason", "Unknown"))
            msg = redact_text(str(ready_cond.get("message", "")))
            findings.append(
                make_finding(
                    "critical",
                    "NODE_NOT_READY",
                    f"node {name} is NotReady (status={ready_status}, reason={reason}): {msg}".strip(": "),
                    "Inspect kubelet, container runtime, and node events before rescheduling workloads.",
                    resource=f"node/{name}",
                )
            )

        active_pressures: List[str] = []
        for cond_type, code, remediation in pressure_rules:
            cond = conditions.get(cond_type) or {}
            if str(cond.get("status", "")) == "True":
                active_pressures.append(cond_type)
                findings.append(
                    make_finding(
                        "critical",
                        code,
                        f"node {name} reports {cond_type}=True: {redact_text(str(cond.get('message', '')))}".strip(": "),
                        remediation,
                        resource=f"node/{name}",
                    )
                )

        node_info = status_obj.get("nodeInfo") or {}
        allocatable = status_obj.get("allocatable") or {}
        taints = [
            f"{t.get('key', '')}={t.get('value', '')}:{t.get('effect', '')}"
            for t in (spec.get("taints") or [])
            if isinstance(t, dict)
        ]
        nodes_out.append(
            {
                "name": name,
                "ready": is_ready,
                "ready_status": ready_status,
                "unschedulable": unschedulable,
                "pressures": active_pressures,
                "kubelet_version": node_info.get("kubeletVersion"),
                "os_image": node_info.get("osImage"),
                "allocatable": {
                    "cpu": allocatable.get("cpu"),
                    "memory": allocatable.get("memory"),
                    "pods": allocatable.get("pods"),
                },
                "taints": taints,
            }
        )

    sorted_f = sort_findings(findings)
    ok, status, rc = compute_status(sorted_f)
    return {
        "command": "nodes",
        "ok": ok,
        "status": status,
        "node_count": len(nodes_out),
        "ready_count": ready_count,
        "unschedulable_count": unschedulable_count,
        "nodes": nodes_out,
        "findings": sorted_f,
    }, rc


def cmd_pods(
    runner: KubectlRunner,
    pre_findings: List[Dict[str, Any]],
    *,
    namespace: Optional[str] = None,
    all_namespaces: bool = False,
    selector: Optional[str] = None,
    restart_threshold: int = DEFAULT_RESTART_THRESHOLD,
) -> Tuple[Dict[str, Any], int]:
    findings: List[Dict[str, Any]] = list(pre_findings)
    args = ["get", "pods", "-o", "json"] + _scope_args(namespace, all_namespaces)
    if selector:
        args.append(f"--selector={selector}")

    ok_get, data, res = runner.get_json(args)
    if not ok_get or data is None:
        findings.append(_kubectl_error_finding(res, "pods"))
        sorted_f = sort_findings(findings)
        ok, status, rc = compute_status(sorted_f, hard_error=True)
        return {
            "command": "pods",
            "ok": ok,
            "status": status,
            "pod_count": 0,
            "phase_counts": {},
            "unhealthy_count": 0,
            "unhealthy_pods": [],
            "findings": sorted_f,
        }, rc

    items = data.get("items") or []
    phase_counts: Dict[str, int] = collections.Counter()
    unhealthy_pods: List[Dict[str, Any]] = []

    for item in items:
        if not isinstance(item, dict):
            continue
        meta = item.get("metadata") or {}
        spec = item.get("spec") or {}
        status_obj = item.get("status") or {}
        pod_ns = str(meta.get("namespace", namespace or "default"))
        pod_name = str(meta.get("name", "<unknown>"))
        pod_ref = f"{pod_ns}/{pod_name}"
        phase = str(status_obj.get("phase", "Unknown"))
        phase_counts[phase] += 1

        pod_reasons: List[str] = []
        total_restarts = 0

        # Evicted / Failed pod status
        status_reason = str(status_obj.get("reason", ""))
        status_msg = redact_text(str(status_obj.get("message", "")))
        if status_reason == "Evicted":
            pod_reasons.append("Evicted")
            findings.append(
                make_finding(
                    "critical",
                    "POD_EVICTED",
                    f"pod {pod_ref} was Evicted: {status_msg}".strip(": "),
                    "Inspect node DiskPressure/MemoryPressure and pod ephemeral-storage usage.",
                    resource=pod_ref,
                )
            )
        elif phase == "Failed":
            pod_reasons.append(status_reason or "Failed")
            detail = f" ({status_reason})" if status_reason else ""
            findings.append(
                make_finding(
                    "critical",
                    "POD_FAILED",
                    f"pod {pod_ref} is in Failed phase{detail}: {status_msg}".strip(": "),
                    "Inspect container termination exit codes, pod events, and previous logs.",
                    resource=pod_ref,
                )
            )
        elif phase == "Unknown":
            pod_reasons.append("Unknown")
            findings.append(
                make_finding(
                    "critical",
                    "POD_UNKNOWN",
                    f"pod {pod_ref} is in Unknown phase: {status_msg}".strip(": "),
                    "Check node kubelet connectivity and node Ready status before taking action.",
                    resource=pod_ref,
                )
            )

        # Pending / Unschedulable
        if phase == "Pending":
            conds = {
                str(c.get("type")): c
                for c in (status_obj.get("conditions") or [])
                if isinstance(c, dict) and c.get("type")
            }
            sched = conds.get("PodScheduled") or {}
            if str(sched.get("status")) == "False" and str(sched.get("reason")) == "Unschedulable":
                pod_reasons.append("Unschedulable")
                findings.append(
                    make_finding(
                        "critical",
                        "POD_PENDING_UNSCHEDULABLE",
                        f"pod {pod_ref} is Unschedulable: {redact_text(str(sched.get('message', '')))}".strip(": "),
                        "Check node allocatable resources, taints/tolerations, affinity rules, and PVC bindings.",
                        resource=pod_ref,
                    )
                )
            else:
                pod_reasons.append("Pending")
                findings.append(
                    make_finding(
                        "warning",
                        "POD_PENDING",
                        f"pod {pod_ref} is in Pending phase",
                        "Inspect pod events and initContainer statuses to determine scheduling or image-pull delay.",
                        resource=pod_ref,
                    )
                )

        # Init container statuses
        for init_st in status_obj.get("initContainerStatuses") or []:
            if not isinstance(init_st, dict):
                continue
            cname = str(init_st.get("name", "<init>"))
            restarts = int(init_st.get("restartCount", 0) or 0)
            total_restarts += restarts
            state = init_st.get("state") or {}
            last_state = init_st.get("lastState") or {}
            waiting = state.get("waiting") or {}
            terminated = state.get("terminated") or {}
            last_term = last_state.get("terminated") or {}
            if waiting:
                w_reason = str(waiting.get("reason", "InitWaiting"))
                if w_reason != "PodInitializing":
                    pod_reasons.append(f"Init:{w_reason}")
                    sev = "critical" if w_reason in ({"CrashLoopBackOff"} | IMAGE_PULL_REASONS | CREATE_CONTAINER_ERROR_REASONS) else "warning"
                    findings.append(
                        make_finding(
                            sev,
                            "POD_INIT_STALLED",
                            f"initContainer {cname} waiting ({w_reason}): {redact_text(str(waiting.get('message', '')))}".strip(": "),
                            f"Inspect init container logs with `logs --namespace {pod_ns} --pod {pod_name} --container {cname}`.",
                            resource=pod_ref,
                        )
                    )
            elif terminated and int(terminated.get("exitCode", 0) or 0) != 0:
                t_reason = str(terminated.get("reason", "Error"))
                pod_reasons.append(f"Init:{t_reason}")
                findings.append(
                    make_finding(
                        "critical",
                        "POD_INIT_STALLED",
                        f"initContainer {cname} terminated with exitCode={terminated.get('exitCode')} ({t_reason})",
                        f"Inspect init container logs with `logs --namespace {pod_ns} --pod {pod_name} --container {cname}`.",
                        resource=pod_ref,
                    )
                )

            for label, term in (("terminated", terminated), ("lastTerminated", last_term)):
                if not term:
                    continue
                t_reason = str(term.get("reason", ""))
                exit_code = term.get("exitCode")
                if t_reason == "OOMKilled" or exit_code == 137:
                    pod_reasons.append(f"Init:{cname}:OOMKilled")
                    findings.append(
                        make_finding(
                            "critical",
                            "POD_OOM_KILLED",
                            f"initContainer {cname} {label} with OOMKilled (exitCode={exit_code}, restarts={restarts})",
                            "Inspect initContainer memory usage vs resources.limits.memory.",
                            resource=pod_ref,
                        )
                    )
                    break

            if restarts >= restart_threshold:
                pod_reasons.append(f"Init:{cname}:restarts={restarts}")
                findings.append(
                    make_finding(
                        "warning",
                        "POD_HIGH_RESTARTS",
                        f"initContainer {cname} has high restart count ({restarts} >= {restart_threshold})",
                        f"Inspect initContainer logs and termination reasons for {pod_ref}.",
                        resource=pod_ref,
                    )
                )

        # Ephemeral container statuses (kubectl debug / live troubleshooting containers)
        for eph_st in status_obj.get("ephemeralContainerStatuses") or []:
            if not isinstance(eph_st, dict):
                continue
            cname = str(eph_st.get("name", "<ephemeral>"))
            restarts = int(eph_st.get("restartCount", 0) or 0)
            total_restarts += restarts
            state = eph_st.get("state") or {}
            last_state = eph_st.get("lastState") or {}
            waiting = state.get("waiting") or {}
            terminated = state.get("terminated") or {}
            last_term = last_state.get("terminated") or {}
            w_reason = str(waiting.get("reason", ""))
            if w_reason in IMAGE_PULL_REASONS:
                pod_reasons.append(f"Ephemeral:{cname}:{w_reason}")
                findings.append(
                    make_finding(
                        "critical",
                        "POD_IMAGE_PULL_BACKOFF",
                        f"ephemeralContainer {cname} failed to pull image ({w_reason}): {redact_text(str(waiting.get('message', '')))}".strip(": "),
                        "Verify debug image reference and registry access.",
                        resource=pod_ref,
                    )
                )
            elif w_reason in CREATE_CONTAINER_ERROR_REASONS:
                pod_reasons.append(f"Ephemeral:{cname}:{w_reason}")
                findings.append(
                    make_finding(
                        "critical",
                        "POD_CREATE_CONTAINER_ERROR",
                        f"ephemeralContainer {cname} failed creation ({w_reason}): {redact_text(str(waiting.get('message', '')))}".strip(": "),
                        "Inspect pod events for ephemeralContainer creation failure.",
                        resource=pod_ref,
                    )
                )
            for label, term in (("terminated", terminated), ("lastTerminated", last_term)):
                if not term:
                    continue
                t_reason = str(term.get("reason", ""))
                exit_code = term.get("exitCode")
                if t_reason == "OOMKilled" or exit_code == 137:
                    pod_reasons.append(f"Ephemeral:{cname}:OOMKilled")
                    findings.append(
                        make_finding(
                            "critical",
                            "POD_OOM_KILLED",
                            f"ephemeralContainer {cname} {label} with OOMKilled (exitCode={exit_code})",
                            "Inspect ephemeral debug container memory usage.",
                            resource=pod_ref,
                        )
                    )
                    break

        # Regular container statuses
        for cst in status_obj.get("containerStatuses") or []:
            if not isinstance(cst, dict):
                continue
            cname = str(cst.get("name", "<container>"))
            restarts = int(cst.get("restartCount", 0) or 0)
            total_restarts += restarts
            ready = bool(cst.get("ready", False))
            state = cst.get("state") or {}
            last_state = cst.get("lastState") or {}
            waiting = state.get("waiting") or {}
            terminated = state.get("terminated") or {}
            last_term = last_state.get("terminated") or {}

            w_reason = str(waiting.get("reason", ""))
            w_msg = redact_text(str(waiting.get("message", "")))

            if w_reason == "CrashLoopBackOff":
                pod_reasons.append(f"{cname}:CrashLoopBackOff")
                findings.append(
                    make_finding(
                        "critical",
                        "POD_CRASH_LOOP_BACKOFF",
                        f"container {cname} is in CrashLoopBackOff (restarts={restarts}): {w_msg}".strip(": "),
                        f"Inspect previous logs via `logs --namespace {pod_ns} --pod {pod_name} --container {cname} --previous`.",
                        resource=pod_ref,
                    )
                )
            elif w_reason in IMAGE_PULL_REASONS:
                pod_reasons.append(f"{cname}:{w_reason}")
                findings.append(
                    make_finding(
                        "critical",
                        "POD_IMAGE_PULL_BACKOFF",
                        f"container {cname} failed to pull image ({w_reason}): {w_msg}".strip(": "),
                        "Verify image name/tag, registry reachability, and imagePullSecrets (never print secret contents).",
                        resource=pod_ref,
                    )
                )
            elif w_reason in CREATE_CONTAINER_ERROR_REASONS:
                pod_reasons.append(f"{cname}:{w_reason}")
                findings.append(
                    make_finding(
                        "critical",
                        "POD_CREATE_CONTAINER_ERROR",
                        f"container {cname} failed creation ({w_reason}): {w_msg}".strip(": "),
                        "Verify referenced ConfigMaps, Secret names, volume mounts, and command/entrypoint.",
                        resource=pod_ref,
                    )
                )

            # OOMKilled check on current or last terminated state
            for label, term in (("terminated", terminated), ("lastTerminated", last_term)):
                if not term:
                    continue
                t_reason = str(term.get("reason", ""))
                exit_code = term.get("exitCode")
                if t_reason == "OOMKilled" or exit_code == 137:
                    pod_reasons.append(f"{cname}:OOMKilled")
                    findings.append(
                        make_finding(
                            "critical",
                            "POD_OOM_KILLED",
                            f"container {cname} {label} with OOMKilled (exitCode={exit_code}, restarts={restarts})",
                            "Inspect container memory usage vs resources.limits.memory and investigate memory leaks.",
                            resource=pod_ref,
                        )
                    )
                    break

            if restarts >= restart_threshold:
                pod_reasons.append(f"{cname}:restarts={restarts}")
                findings.append(
                    make_finding(
                        "warning",
                        "POD_HIGH_RESTARTS",
                        f"container {cname} has high restart count ({restarts} >= {restart_threshold})",
                        f"Inspect previous container logs and termination reasons for {pod_ref}.",
                        resource=pod_ref,
                    )
                )

            if phase == "Running" and not ready and not w_reason:
                pod_reasons.append(f"{cname}:NotReady")
                findings.append(
                    make_finding(
                        "warning",
                        "POD_NOT_READY",
                        f"container {cname} is Running but not Ready",
                        "Check readinessProbe configuration and recent Unhealthy events.",
                        resource=pod_ref,
                    )
                )

        # Pod-level spec hygiene (skip completed Jobs / Succeeded pods for probe checks)
        if phase not in ("Succeeded",) and status_reason != "Evicted":
            containers = spec.get("containers") or []
            init_containers = spec.get("initContainers") or []
            ephemeral_containers = spec.get("ephemeralContainers") or []
            is_job = any(
                isinstance(o, dict) and o.get("kind") == "Job"
                for o in (meta.get("ownerReferences") or [])
            )
            _audit_container_specs(
                containers,
                pod_ref,
                "POD",
                findings,
                check_probes=not is_job,
            )
            if init_containers:
                _audit_container_specs(
                    init_containers,
                    pod_ref,
                    "POD",
                    findings,
                    check_probes=False,
                )
            if ephemeral_containers:
                _audit_container_specs(
                    ephemeral_containers,
                    pod_ref,
                    "POD",
                    findings,
                    check_probes=False,
                )
            if spec.get("hostPID") is True or spec.get("hostNetwork") is True:
                flags = [f for f in ("hostPID", "hostNetwork") if spec.get(f) is True]
                findings.append(
                    make_finding(
                        "warning",
                        "POD_HOST_NAMESPACE",
                        f"pod {pod_ref} shares host namespaces: {', '.join(flags)}",
                        "Verify host namespace sharing is strictly required for this workload.",
                        resource=pod_ref,
                    )
                )

        if pod_reasons or phase not in ("Running", "Succeeded"):
            unhealthy_pods.append(
                {
                    "namespace": pod_ns,
                    "name": pod_name,
                    "phase": phase,
                    "node": spec.get("nodeName"),
                    "restarts": total_restarts,
                    "reasons": sorted(set(pod_reasons)),
                }
            )

    sorted_f = sort_findings(findings)
    ok, status, rc = compute_status(sorted_f)
    return {
        "command": "pods",
        "ok": ok,
        "status": status,
        "pod_count": len(items),
        "phase_counts": dict(phase_counts),
        "unhealthy_count": len(unhealthy_pods),
        "unhealthy_pods": unhealthy_pods,
        "findings": sorted_f,
    }, rc


def _event_timestamp(event: Dict[str, Any]) -> str:
    series = event.get("series") or {}
    return str(
        series.get("lastObservedTime")
        or event.get("lastTimestamp")
        or event.get("eventTime")
        or (event.get("metadata") or {}).get("creationTimestamp")
        or ""
    )


def cmd_events(
    runner: KubectlRunner,
    pre_findings: List[Dict[str, Any]],
    *,
    namespace: Optional[str] = None,
    all_namespaces: bool = False,
    limit: int = DEFAULT_EVENT_LIMIT,
    include_normal: bool = False,
) -> Tuple[Dict[str, Any], int]:
    findings: List[Dict[str, Any]] = list(pre_findings)
    args = ["get", "events", "-o", "json"] + _scope_args(namespace, all_namespaces)
    if not include_normal:
        args.append("--field-selector=type=Warning")

    ok_get, data, res = runner.get_json(args)
    if not ok_get or data is None:
        findings.append(_kubectl_error_finding(res, "events"))
        sorted_f = sort_findings(findings)
        ok, status, rc = compute_status(sorted_f, hard_error=True)
        return {
            "command": "events",
            "ok": ok,
            "status": status,
            "event_count": 0,
            "warning_count": 0,
            "reason_counts": {},
            "events": [],
            "findings": sorted_f,
        }, rc

    items = [e for e in (data.get("items") or []) if isinstance(e, dict)]
    if not include_normal:
        items = [e for e in items if str(e.get("type", "")) == "Warning"]

    items.sort(key=_event_timestamp, reverse=True)
    limited = items[:limit]

    reason_counts: Dict[str, int] = collections.Counter()
    warning_count = 0
    events_out: List[Dict[str, Any]] = []

    for ev in limited:
        ev_type = str(ev.get("type", "Unknown"))
        reason = str(ev.get("reason", "Unknown"))
        series = ev.get("series") or {}
        count = int(series.get("count") or ev.get("count") or 1)
        involved = ev.get("involvedObject") or ev.get("regarding") or {}
        inv_kind = str(involved.get("kind", ""))
        inv_ns = str(involved.get("namespace") or (ev.get("metadata") or {}).get("namespace") or "")
        inv_name = str(involved.get("name", ""))
        obj_ref = f"{inv_ns}/{inv_kind}/{inv_name}" if inv_ns else f"{inv_kind}/{inv_name}"
        raw_msg = ev.get("message") if ev.get("message") is not None else ev.get("note", "")
        redacted_msg = truncate_line(redact_text(str(raw_msg or "")))

        if ev_type == "Warning":
            warning_count += 1
            reason_counts[reason] += count

        events_out.append(
            {
                "timestamp": _event_timestamp(ev),
                "type": ev_type,
                "reason": reason,
                "count": count,
                "object": obj_ref,
                "message": redacted_msg,
            }
        )

    if warning_count > 0:
        top_reasons = ", ".join(
            f"{r}({c})" for r, c in collections.Counter(reason_counts).most_common(5)
        )
        findings.append(
            make_finding(
                "warning",
                "EVENT_WARNING",
                f"detected {warning_count} Warning event(s); top reasons: {top_reasons}",
                "Inspect affected pods, nodes, or PVCs referenced in the Warning events.",
                resource=namespace or ("all-namespaces" if all_namespaces else "default"),
            )
        )

    sorted_f = sort_findings(findings)
    ok, status, rc = compute_status(sorted_f)
    return {
        "command": "events",
        "ok": ok,
        "status": status,
        "event_count": len(events_out),
        "warning_count": warning_count,
        "reason_counts": dict(reason_counts),
        "events": events_out,
        "findings": sorted_f,
    }, rc


def _is_zero_int_or_pct(val: Any) -> bool:
    if isinstance(val, int) and not isinstance(val, bool):
        return val == 0
    if isinstance(val, str):
        s = val.strip()
        if s == "0":
            return True
        if s.endswith("%") and s[:-1].isdigit():
            return int(s[:-1]) == 0
    return False


def _max_unavailable_is_full(val: Any, desired: int) -> bool:
    if desired <= 0:
        return False
    if isinstance(val, int) and not isinstance(val, bool):
        return val >= desired
    if isinstance(val, str):
        s = val.strip()
        if s.endswith("%") and s[:-1].isdigit():
            return int(s[:-1]) >= 100
        if s.isdigit():
            return int(s) >= desired
    return False


def _inspect_workload_item(item: Dict[str, Any], default_ns: str, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    kind = str(item.get("kind", "Workload"))
    meta = item.get("metadata") or {}
    spec = item.get("spec") or {}
    status_obj = item.get("status") or {}
    ns = str(meta.get("namespace", default_ns))
    name = str(meta.get("name", "<unknown>"))
    ref = f"{ns}/{kind.lower()}/{name}"

    if kind == "DaemonSet":
        desired = int(status_obj.get("desiredNumberScheduled", 0) or 0)
        ready = int(status_obj.get("numberReady", 0) or 0)
        unavailable = int(status_obj.get("numberUnavailable", max(0, desired - ready)) or 0)
    else:
        desired = int(spec.get("replicas", 1) if spec.get("replicas") is not None else 1)
        ready = int(status_obj.get("readyReplicas", 0) or 0)
        unavailable = int(status_obj.get("unavailableReplicas", max(0, desired - ready)) or 0)

    if desired > 0 and (ready < desired or unavailable > 0):
        findings.append(
            make_finding(
                "critical",
                "WORKLOAD_UNAVAILABLE_REPLICAS",
                f"{ref} has {ready}/{desired} ready replicas (unavailable={unavailable})",
                f"Inspect pods and events for {ref} before triggering further rollouts.",
                resource=ref,
            )
        )

    if kind in ("Deployment", "StatefulSet") and desired == 1:
        findings.append(
            make_finding(
                "warning",
                "WORKLOAD_SINGLE_REPLICA",
                f"{ref} runs with replicas=1 (no redundancy during rollout or node drain)",
                "Consider scaling to >=2 replicas with a PodDisruptionBudget for zero-downtime updates.",
                resource=ref,
            )
        )

    if kind == "Deployment":
        strategy_obj = spec.get("strategy") or {}
        strategy_type = str(strategy_obj.get("type", "RollingUpdate"))
        if strategy_type == "Recreate":
            findings.append(
                make_finding(
                    "warning",
                    "WORKLOAD_RECREATE_STRATEGY",
                    f"{ref} uses Recreate deployment strategy (causes downtime during rollout)",
                    "Verify downtime window is approved or switch to RollingUpdate if workload supports it.",
                    resource=ref,
                )
            )
        elif strategy_type == "RollingUpdate":
            rolling = strategy_obj.get("rollingUpdate") or {}
            max_unavail = rolling.get("maxUnavailable")
            max_surge = rolling.get("maxSurge")
            if max_unavail is not None and max_surge is not None:
                if _is_zero_int_or_pct(max_unavail) and _is_zero_int_or_pct(max_surge):
                    findings.append(
                        make_finding(
                            "critical",
                            "WORKLOAD_ROLLOUT_DEADLOCK",
                            f"{ref} RollingUpdate has maxUnavailable=0 and maxSurge=0 (rollout cannot progress)",
                            "Set maxSurge or maxUnavailable to a non-zero value before triggering a rollout.",
                            resource=ref,
                        )
                    )
            if desired >= 2 and max_unavail is not None and _max_unavailable_is_full(max_unavail, desired):
                findings.append(
                    make_finding(
                        "warning",
                        "WORKLOAD_ROLLOUT_UNSAFE_MAX_UNAVAILABLE",
                        f"{ref} RollingUpdate maxUnavailable={max_unavail!r} allows taking all {desired} replicas down at once",
                        "Lower maxUnavailable (e.g. 25% or 1) to preserve availability during rollouts.",
                        resource=ref,
                    )
                )
        if spec.get("paused") is True:
            findings.append(
                make_finding(
                    "warning",
                    "WORKLOAD_PAUSED",
                    f"{ref} rollout is paused (spec.paused=true)",
                    "Verify whether an earlier rollout was intentionally paused before applying changes.",
                    resource=ref,
                )
            )
        for cond in status_obj.get("conditions") or []:
            if not isinstance(cond, dict):
                continue
            if (
                str(cond.get("type")) == "Progressing"
                and str(cond.get("status")) == "False"
                and str(cond.get("reason")) == "ProgressDeadlineExceeded"
            ):
                findings.append(
                    make_finding(
                        "critical",
                        "WORKLOAD_PROGRESS_DEADLINE_EXCEEDED",
                        f"{ref} exceeded rollout progress deadline: {redact_text(str(cond.get('message', '')))}".strip(": "),
                        f"Inspect failing pods/events and consider `kubectl rollout undo deployment/{name} -n {ns}` after confirmation.",
                        resource=ref,
                    )
                )

    template_spec = (spec.get("template") or {}).get("spec") or {}
    containers = template_spec.get("containers") or []
    init_containers = template_spec.get("initContainers") or []
    _audit_container_specs(containers, ref, "WORKLOAD", findings, check_probes=True)
    if init_containers:
        _audit_container_specs(init_containers, ref, "WORKLOAD", findings, check_probes=False)

    return {
        "kind": kind,
        "namespace": ns,
        "name": name,
        "desired": desired,
        "ready": ready,
        "unavailable": unavailable,
        "paused": bool(spec.get("paused", False)) if kind == "Deployment" else False,
        "strategy": (spec.get("strategy") or {}).get("type") if kind == "Deployment" else None,
        "pod_labels": ((spec.get("template") or {}).get("metadata") or {}).get("labels") or {},
    }


def cmd_workloads(
    runner: KubectlRunner,
    pre_findings: List[Dict[str, Any]],
    *,
    namespace: Optional[str] = None,
    all_namespaces: bool = False,
) -> Tuple[Dict[str, Any], int]:
    findings: List[Dict[str, Any]] = list(pre_findings)
    args = [
        "get",
        "deployments,statefulsets,daemonsets",
        "-o",
        "json",
    ] + _scope_args(namespace, all_namespaces)

    ok_get, data, res = runner.get_json(args)
    if not ok_get or data is None:
        findings.append(_kubectl_error_finding(res, "workloads"))
        sorted_f = sort_findings(findings)
        ok, status, rc = compute_status(sorted_f, hard_error=True)
        return {
            "command": "workloads",
            "ok": ok,
            "status": status,
            "workload_count": 0,
            "workloads": [],
            "findings": sorted_f,
        }, rc

    default_ns = namespace or "default"
    workloads_out = [
        {k: v for k, v in _inspect_workload_item(item, default_ns, findings).items() if k != "pod_labels"}
        for item in (data.get("items") or [])
        if isinstance(item, dict)
    ]

    sorted_f = sort_findings(findings)
    ok, status, rc = compute_status(sorted_f)
    return {
        "command": "workloads",
        "ok": ok,
        "status": status,
        "workload_count": len(workloads_out),
        "workloads": workloads_out,
        "findings": sorted_f,
    }, rc


def cmd_storage(
    runner: KubectlRunner,
    pre_findings: List[Dict[str, Any]],
    *,
    namespace: Optional[str] = None,
    all_namespaces: bool = False,
) -> Tuple[Dict[str, Any], int]:
    findings: List[Dict[str, Any]] = list(pre_findings)
    pvc_args = ["get", "persistentvolumeclaims", "-o", "json"] + _scope_args(
        namespace, all_namespaces
    )
    ok_pvc, pvc_data, pvc_res = runner.get_json(pvc_args)
    if not ok_pvc or pvc_data is None:
        findings.append(_kubectl_error_finding(pvc_res, "storage/pvc"))
        sorted_f = sort_findings(findings)
        ok, status, rc = compute_status(sorted_f, hard_error=True)
        return {
            "command": "storage",
            "ok": ok,
            "status": status,
            "pvc_count": 0,
            "pv_count": 0,
            "pvcs": [],
            "pvs": [],
            "findings": sorted_f,
        }, rc

    pvcs_out: List[Dict[str, Any]] = []
    for item in pvc_data.get("items") or []:
        if not isinstance(item, dict):
            continue
        meta = item.get("metadata") or {}
        spec = item.get("spec") or {}
        st = item.get("status") or {}
        ns = str(meta.get("namespace", namespace or "default"))
        name = str(meta.get("name", "<unknown>"))
        phase = str(st.get("phase", "Unknown"))
        terminating = bool(meta.get("deletionTimestamp"))
        ref = f"{ns}/pvc/{name}"
        if terminating:
            findings.append(
                make_finding(
                    "warning",
                    "PVC_TERMINATING",
                    f"PVC {ref} is stuck in Terminating state (deletionTimestamp={meta.get('deletionTimestamp')})",
                    "Check pods still mounting this PVC and kubernetes.io/pvc-protection finalizers before removing anything.",
                    resource=ref,
                )
            )
        if phase == "Pending":
            findings.append(
                make_finding(
                    "critical",
                    "PVC_PENDING",
                    f"PVC {ref} is Pending (unbound; storageClass={spec.get('storageClassName')})",
                    "Check StorageClass, CSI provisioner events, and WaitForFirstConsumer scheduling.",
                    resource=ref,
                )
            )
        elif phase == "Lost":
            findings.append(
                make_finding(
                    "critical",
                    "PVC_LOST",
                    f"PVC {ref} is Lost (bound volume missing)",
                    "Do NOT delete PVC blindly; inspect underlying PV and storage backend.",
                    resource=ref,
                )
            )
        pvcs_out.append(
            {
                "namespace": ns,
                "name": name,
                "phase": "Terminating" if terminating else phase,
                "terminating": terminating,
                "storage_class": spec.get("storageClassName"),
                "volume_name": spec.get("volumeName"),
                "capacity": (st.get("capacity") or {}).get("storage"),
            }
        )

    # Cluster-scoped PVs (handle RBAC Forbidden gracefully as a warning)
    pvs_out: List[Dict[str, Any]] = []
    ok_pv, pv_data, pv_res = runner.get_json(["get", "persistentvolumes", "-o", "json"])
    if ok_pv and pv_data is not None:
        for item in pv_data.get("items") or []:
            if not isinstance(item, dict):
                continue
            meta = item.get("metadata") or {}
            spec = item.get("spec") or {}
            st = item.get("status") or {}
            name = str(meta.get("name", "<unknown>"))
            phase = str(st.get("phase", "Unknown"))
            terminating = bool(meta.get("deletionTimestamp"))
            reclaim = str(spec.get("persistentVolumeReclaimPolicy", ""))
            ref = f"pv/{name}"
            if terminating:
                findings.append(
                    make_finding(
                        "warning",
                        "PV_TERMINATING",
                        f"PersistentVolume {ref} is stuck in Terminating state (deletionTimestamp={meta.get('deletionTimestamp')})",
                        "Inspect claimRef, storage backend detach status, and pv-protection finalizers.",
                        resource=ref,
                    )
                )
            if phase == "Failed":
                findings.append(
                    make_finding(
                        "critical",
                        "PV_FAILED",
                        f"PersistentVolume {ref} is in Failed phase (reclaimPolicy={reclaim})",
                        "Inspect storage controller logs and PV events before manual cleanup.",
                        resource=ref,
                    )
                )
            elif phase == "Released":
                findings.append(
                    make_finding(
                        "warning",
                        "PV_RELEASED",
                        f"PersistentVolume {ref} is Released (reclaimPolicy={reclaim}); data may still be retained",
                        "Confirm whether retained volume data is still needed before any reclaim action.",
                        resource=ref,
                    )
                )
            pvs_out.append(
                {
                    "name": name,
                    "phase": "Terminating" if terminating else phase,
                    "terminating": terminating,
                    "reclaim_policy": reclaim,
                    "storage_class": spec.get("storageClassName"),
                    "capacity": (spec.get("capacity") or {}).get("storage"),
                }
            )
    elif pv_res.get("error_code") == "KUBECTL_RBAC_FORBIDDEN":
        findings.append(
            make_finding(
                "warning",
                "PV_LIST_FORBIDDEN",
                "RBAC prevented listing cluster-scoped PersistentVolumes; PVC audit completed",
                "Grant read-only `get/list persistentvolumes` if cluster PV inspection is needed.",
                resource="storage/pv",
            )
        )
    else:
        findings.append(_kubectl_error_finding(pv_res, "storage/pv"))
        sorted_f = sort_findings(findings)
        ok, status, rc = compute_status(sorted_f, hard_error=True)
        return {
            "command": "storage",
            "ok": ok,
            "status": status,
            "pvc_count": len(pvcs_out),
            "pv_count": 0,
            "pvcs": pvcs_out,
            "pvs": [],
            "findings": sorted_f,
        }, rc

    sorted_f = sort_findings(findings)
    ok, status, rc = compute_status(sorted_f)
    return {
        "command": "storage",
        "ok": ok,
        "status": status,
        "pvc_count": len(pvcs_out),
        "pv_count": len(pvs_out),
        "pvcs": pvcs_out,
        "pvs": pvs_out,
        "findings": sorted_f,
    }, rc


def analyze_log_text(raw_text: str, max_samples: int = DEFAULT_MAX_SAMPLES) -> Dict[str, Any]:
    """Categorize and redact bounded pod log output in linear time."""
    # Redact multi-line (and truncated/unterminated) PEM/PGP private key blocks BEFORE splitting lines
    sanitized_full = redact_pem_private_keys(raw_text)
    lines = sanitized_full.split("\n")
    if lines and lines[-1] == "":
        lines = lines[:-1]

    categories: Dict[str, int] = collections.Counter()
    samples: List[str] = []
    matched_lines = 0
    redacted_lines: List[str] = []

    for line in lines:
        redacted = redact_text(line)
        redacted_lines.append(redacted)
        line_matched = False
        for cat_name, pattern in LOG_CATEGORY_PATTERNS:
            if pattern.search(redacted):
                categories[cat_name] += 1
                line_matched = True
        if line_matched:
            matched_lines += 1
            if len(samples) < max_samples:
                samples.append(truncate_line(redacted))

    # Provide bounded redacted tail preview even if no error category matched
    tail_preview = [truncate_line(ln) for ln in redacted_lines[-min(10, max_samples) :]]
    return {
        "line_count": len(lines),
        "matched_error_lines": matched_lines,
        "categories": dict(categories),
        "samples": samples,
        "tail_preview": tail_preview,
    }


def cmd_logs(
    runner: KubectlRunner,
    pre_findings: List[Dict[str, Any]],
    *,
    pod: str,
    namespace: Optional[str] = None,
    container: Optional[str] = None,
    tail: int = DEFAULT_TAIL_LINES,
    since: Optional[str] = None,
    previous: bool = False,
    max_samples: int = DEFAULT_MAX_SAMPLES,
) -> Tuple[Dict[str, Any], int]:
    findings: List[Dict[str, Any]] = list(pre_findings)
    pod_ref = f"{namespace or 'default'}/{pod}"
    args = ["logs", f"--tail={tail}", f"--limit-bytes={MAX_OUTPUT_BYTES}"]
    if namespace:
        args.append(f"--namespace={namespace}")
    if container:
        args.append(f"--container={container}")
    if since:
        args.append(f"--since={since}")
    if previous:
        args.append("--previous")
    args.extend(["--", pod])

    res = runner.run(args)
    if not res["ok"]:
        findings.append(_kubectl_error_finding(res, pod_ref))
        sorted_f = sort_findings(findings)
        ok, status, rc = compute_status(sorted_f, hard_error=True)
        return {
            "command": "logs",
            "ok": ok,
            "status": status,
            "pod": pod,
            "namespace": namespace,
            "container": container,
            "previous": previous,
            "tail": tail,
            "truncated": res["truncated"],
            "analysis": None,
            "findings": sorted_f,
        }, rc

    analysis = analyze_log_text(res["stdout"], max_samples=max_samples)
    if res["truncated"]:
        findings.append(
            make_finding(
                "warning",
                "LOG_OUTPUT_TRUNCATED",
                f"log output exceeded {MAX_OUTPUT_BYTES} byte cap and was truncated",
                "Narrow --tail or --since to inspect targeted windows.",
                resource=pod_ref,
            )
        )
    if analysis["line_count"] == 0 and not previous:
        findings.append(
            make_finding(
                "info",
                "LOG_EMPTY",
                f"no log lines returned for current container instance of {pod_ref}",
                "If the pod recently crashed or restarted, re-run with --previous or specify --container <name>.",
                resource=pod_ref,
            )
        )
    if analysis["matched_error_lines"] > 0:
        summary_cats = ", ".join(
            f"{k}={v}" for k, v in sorted(analysis["categories"].items())
        )
        findings.append(
            make_finding(
                "warning",
                "LOG_ERROR_SIGNATURES",
                f"found {analysis['matched_error_lines']} error line(s) in {pod_ref}: {summary_cats}",
                "Review redacted log samples and correlate with pod termination reasons and events.",
                resource=pod_ref,
            )
        )

    sorted_f = sort_findings(findings)
    ok, status, rc = compute_status(sorted_f)
    return {
        "command": "logs",
        "ok": ok,
        "status": status,
        "pod": pod,
        "namespace": namespace,
        "container": container,
        "previous": previous,
        "tail": tail,
        "truncated": res["truncated"],
        "analysis": analysis,
        "findings": sorted_f,
    }, rc


def _selector_matches_labels(selector: Dict[str, Any], labels: Dict[str, Any]) -> bool:
    if not selector or not labels:
        return False
    match_labels = selector.get("matchLabels") or {}
    if match_labels:
        for k, v in match_labels.items():
            if labels.get(k) != v:
                return False
    match_exprs = selector.get("matchExpressions") or []
    for expr in match_exprs:
        if not isinstance(expr, dict):
            continue
        key = expr.get("key")
        op = expr.get("operator")
        vals = expr.get("values") or []
        if op == "In" and labels.get(key) not in vals:
            return False
        if op == "NotIn" and labels.get(key) in vals:
            return False
        if op == "Exists" and key not in labels:
            return False
        if op == "DoesNotExist" and key in labels:
            return False
    return bool(match_labels or match_exprs)


def cmd_rollout_preflight(
    runner: KubectlRunner,
    pre_findings: List[Dict[str, Any]],
    *,
    namespace: Optional[str] = None,
    all_namespaces: bool = False,
    deployment: Optional[str] = None,
) -> Tuple[Dict[str, Any], int]:
    """Strictly read-only rollout safety preflight across Deployments, PDBs, Nodes, and Events."""
    findings: List[Dict[str, Any]] = list(pre_findings)
    hard_error = False

    # 1. Inspect target Deployment or all Deployments in scope
    if deployment:
        dep_args = ["get", "deployment", "-o", "json"]
        if namespace:
            dep_args.append(f"--namespace={namespace}")
        dep_args.extend(["--", deployment])
    else:
        dep_args = ["get", "deployments", "-o", "json"] + _scope_args(namespace, all_namespaces)

    ok_dep, dep_data, dep_res = runner.get_json(dep_args)
    deployments_out: List[Dict[str, Any]] = []
    if ok_dep and dep_data is not None:
        raw_items = [dep_data] if dep_data.get("kind") == "Deployment" else (dep_data.get("items") or [])
        default_ns = namespace or "default"
        for item in raw_items:
            if isinstance(item, dict):
                deployments_out.append(_inspect_workload_item(item, default_ns, findings))
        if deployment and not deployments_out:
            hard_error = True
            findings.append(
                make_finding(
                    "critical",
                    "RESOURCE_NOT_FOUND",
                    f"deployment {deployment} not found in namespace {default_ns}",
                    "Verify the Deployment name and --namespace before rollout.",
                    resource=f"{default_ns}/deployment/{deployment}",
                )
            )
    else:
        hard_error = True
        findings.append(_kubectl_error_finding(dep_res, deployment or "deployments"))

    # 2. Inspect PodDisruptionBudgets in scope
    pdb_args = ["get", "poddisruptionbudgets", "-o", "json"] + _scope_args(
        namespace, all_namespaces
    )
    ok_pdb, pdb_data, pdb_res = runner.get_json(pdb_args)
    pdbs_out: List[Dict[str, Any]] = []
    if ok_pdb and pdb_data is not None:
        for item in pdb_data.get("items") or []:
            if not isinstance(item, dict):
                continue
            meta = item.get("metadata") or {}
            spec = item.get("spec") or {}
            st = item.get("status") or {}
            ns = str(meta.get("namespace", namespace or "default"))
            name = str(meta.get("name", "<unknown>"))
            disruptions_allowed = int(st.get("disruptionsAllowed", 0) or 0)
            current_healthy = int(st.get("currentHealthy", 0) or 0)
            desired_healthy = int(st.get("desiredHealthy", 0) or 0)
            raw_expected = st.get("expectedPods")
            expected_pods = int(raw_expected) if raw_expected is not None else None
            pdb_entry = {
                "namespace": ns,
                "name": name,
                "disruptions_allowed": disruptions_allowed,
                "current_healthy": current_healthy,
                "desired_healthy": desired_healthy,
                "expected_pods": expected_pods,
                "selector": spec.get("selector") or {},
            }
            pdbs_out.append(pdb_entry)
            is_empty_pdb = (
                expected_pods == 0
                if expected_pods is not None
                else (desired_healthy == 0 and current_healthy == 0)
            )
            matches_target = any(
                dep["namespace"] == ns
                and _selector_matches_labels(pdb_entry["selector"], dep.get("pod_labels") or {})
                for dep in deployments_out
            )
            if disruptions_allowed == 0 and not is_empty_pdb and matches_target:
                findings.append(
                    make_finding(
                        "critical",
                        "PDB_DISRUPTIONS_BLOCKED",
                        f"PDB {ns}/{name} has disruptionsAllowed=0 (healthy={current_healthy}/{desired_healthy})",
                        "Resolve pod unavailability or verify PDB budget before rollout or node drain.",
                        resource=f"{ns}/pdb/{name}",
                    )
                )
    elif pdb_res.get("error_code") == "KUBECTL_RBAC_FORBIDDEN":
        findings.append(
            make_finding(
                "warning",
                "PDB_LIST_FORBIDDEN",
                "RBAC prevented listing PodDisruptionBudgets; PDB coverage unverified",
                "Verify PDBs manually or grant read-only access to policy/poddisruptionbudgets.",
                resource="poddisruptionbudgets",
            )
        )
    else:
        hard_error = True
        findings.append(_kubectl_error_finding(pdb_res, "poddisruptionbudgets"))

    # Check if multi-replica Deployments lack a matching PDB
    for dep in deployments_out:
        if dep["desired"] >= 2:
            matched_pdb = any(
                p["namespace"] == dep["namespace"]
                and _selector_matches_labels(p["selector"], dep.get("pod_labels") or {})
                for p in pdbs_out
            )
            if not matched_pdb:
                ref = f"{dep['namespace']}/deployment/{dep['name']}"
                findings.append(
                    make_finding(
                        "warning",
                        "PDB_MISSING",
                        f"{ref} has {dep['desired']} replicas but no matching PodDisruptionBudget",
                        "Define a PodDisruptionBudget to protect availability during node drains and rollouts.",
                        resource=ref,
                    )
                )

    # 3. Inspect cluster node readiness/pressure
    nodes_payload, _ = cmd_nodes(runner, [])
    findings.extend(nodes_payload["findings"])

    # 4. Inspect recent Warning events in scope
    events_payload, _ = cmd_events(
        runner,
        [],
        namespace=namespace,
        all_namespaces=all_namespaces,
        limit=25,
    )
    findings.extend(events_payload["findings"])

    sorted_f = sort_findings(findings)
    ok, status, rc = compute_status(sorted_f, hard_error=hard_error)
    safe_to_rollout = (not hard_error) and not any(
        f.get("severity") == "critical" for f in sorted_f
    )

    ns_flag = f"-n {namespace}" if namespace else "-n <namespace>"
    dep_target = f"deployment/{deployment}" if deployment else "deployment/<name>"
    recommended_next_steps = [
        f"kubectl diff -f <manifest.yaml> {ns_flag}",
        f"kubectl apply --dry-run=server -f <manifest.yaml> {ns_flag}",
        f"kubectl rollout history {dep_target} {ns_flag}",
        f"Rollback command if needed: kubectl rollout undo {dep_target} {ns_flag}",
    ]

    # Strip internal pod_labels helper from clean JSON output
    clean_deployments = [
        {k: v for k, v in d.items() if k != "pod_labels"} for d in deployments_out
    ]
    clean_pdbs = [{k: v for k, v in p.items() if k != "selector"} for p in pdbs_out]

    return {
        "command": "rollout-preflight",
        "ok": ok,
        "status": status,
        "safe_to_rollout": safe_to_rollout,
        "deployment_count": len(clean_deployments),
        "deployments": clean_deployments,
        "pdbs": clean_pdbs,
        "nodes_summary": {
            "node_count": nodes_payload["node_count"],
            "ready_count": nodes_payload["ready_count"],
            "unschedulable_count": nodes_payload["unschedulable_count"],
        },
        "warning_event_count": events_payload["warning_count"],
        "recommended_next_steps": recommended_next_steps,
        "findings": sorted_f,
    }, rc


def cmd_summary(
    runner: KubectlRunner,
    pre_findings: List[Dict[str, Any]],
    *,
    namespace: Optional[str] = None,
    all_namespaces: bool = False,
) -> Tuple[Dict[str, Any], int]:
    cluster_data, _ = cmd_cluster(runner, [])
    # Short-circuit cleanly if kubectl binary is missing (keep identical JSON schema)
    if any(f.get("code") == "KUBECTL_MISSING" for f in cluster_data["findings"]):
        all_findings = sort_findings(pre_findings + cluster_data["findings"])
        ok, status, rc = compute_status(all_findings, hard_error=True)
        return {
            "command": "summary",
            "ok": ok,
            "status": status,
            "counts": {
                "nodes": 0,
                "nodes_ready": 0,
                "pods": 0,
                "pods_unhealthy": 0,
                "workloads": 0,
                "pvcs": 0,
                "pvs": 0,
                "warning_events": 0,
            },
            "cluster": {
                "context": cluster_data.get("context"),
                "server_reachable": False,
                "client_version": None,
                "server_version": None,
            },
            "findings": all_findings,
        }, rc

    nodes_data, _ = cmd_nodes(runner, [])
    pods_data, _ = cmd_pods(
        runner, [], namespace=namespace, all_namespaces=all_namespaces
    )
    workloads_data, _ = cmd_workloads(
        runner, [], namespace=namespace, all_namespaces=all_namespaces
    )
    storage_data, _ = cmd_storage(
        runner, [], namespace=namespace, all_namespaces=all_namespaces
    )
    events_data, _ = cmd_events(
        runner, [], namespace=namespace, all_namespaces=all_namespaces
    )

    all_findings = sort_findings(
        pre_findings
        + cluster_data["findings"]
        + nodes_data["findings"]
        + pods_data["findings"]
        + workloads_data["findings"]
        + storage_data["findings"]
        + events_data["findings"]
    )
    hard_error = not (
        cluster_data["ok"]
        and nodes_data["ok"]
        and pods_data["ok"]
        and workloads_data["ok"]
        and storage_data["ok"]
        and events_data["ok"]
    )
    ok, status, rc = compute_status(all_findings, hard_error=hard_error)
    return {
        "command": "summary",
        "ok": ok,
        "status": status,
        "counts": {
            "nodes": nodes_data.get("node_count", 0),
            "nodes_ready": nodes_data.get("ready_count", 0),
            "pods": pods_data.get("pod_count", 0),
            "pods_unhealthy": pods_data.get("unhealthy_count", 0),
            "workloads": workloads_data.get("workload_count", 0),
            "pvcs": storage_data.get("pvc_count", 0),
            "pvs": storage_data.get("pv_count", 0),
            "warning_events": events_data.get("warning_count", 0),
        },
        "cluster": {
            "context": cluster_data["context"],
            "server_reachable": cluster_data["server_reachable"],
            "client_version": cluster_data["client_version"],
            "server_version": cluster_data["server_version"],
        },
        "findings": all_findings,
    }, rc


# --- Human-Readable Formatter ---

def format_human(payload: Dict[str, Any]) -> str:
    cmd = payload.get("command", "k8s")
    status = str(payload.get("status", "unknown")).upper()
    lines = [f"{cmd}: {status}"]

    if cmd == "cluster":
        lines.append(
            f"context={payload.get('context') or '<none>'} "
            f"reachable={payload.get('server_reachable')} "
            f"client={payload.get('client_version') or '-'} "
            f"server={payload.get('server_version') or '-'}"
        )
    elif cmd == "nodes":
        lines.append(
            f"nodes={payload.get('node_count', 0)} "
            f"ready={payload.get('ready_count', 0)} "
            f"unschedulable={payload.get('unschedulable_count', 0)}"
        )
    elif cmd == "pods":
        lines.append(
            f"pods={payload.get('pod_count', 0)} "
            f"unhealthy={payload.get('unhealthy_count', 0)}"
        )
    elif cmd == "events":
        lines.append(
            f"events={payload.get('event_count', 0)} "
            f"warnings={payload.get('warning_count', 0)}"
        )
    elif cmd == "workloads":
        lines.append(f"workloads={payload.get('workload_count', 0)}")
    elif cmd == "storage":
        lines.append(
            f"pvcs={payload.get('pvc_count', 0)} pvs={payload.get('pv_count', 0)}"
        )
    elif cmd == "logs":
        analysis = payload.get("analysis") or {}
        lines.append(
            f"pod={payload.get('pod')} lines={analysis.get('line_count', 0)} "
            f"error_lines={analysis.get('matched_error_lines', 0)}"
        )
        for sample in analysis.get("samples") or []:
            lines.append(f"  sample: {sample}")
    elif cmd == "rollout-preflight":
        lines.append(
            f"safe_to_rollout={payload.get('safe_to_rollout')} "
            f"deployments={payload.get('deployment_count', 0)} "
            f"pdbs={len(payload.get('pdbs') or [])}"
        )
    elif cmd == "summary":
        counts = payload.get("counts") or {}
        if counts:
            lines.append(
                f"nodes={counts.get('nodes_ready', 0)}/{counts.get('nodes', 0)} "
                f"pods={counts.get('pods', 0)} (unhealthy={counts.get('pods_unhealthy', 0)}) "
                f"workloads={counts.get('workloads', 0)} "
                f"pvcs={counts.get('pvcs', 0)} "
                f"warnings={counts.get('warning_events', 0)}"
            )

    findings = payload.get("findings") or []
    if findings:
        lines.append(f"findings ({len(findings)}):")
        for f in findings:
            sev = str(f.get("severity", "info")).upper()
            res = f" [{f['resource']}]" if f.get("resource") else ""
            lines.append(f"  [{sev}] {f.get('code')}{res}: {f.get('message')}")
            if f.get("remediation"):
                lines.append(f"    remediation: {f['remediation']}")
    else:
        lines.append("findings (0): clean")

    return "\n".join(lines) + "\n"


# --- CLI Argument Parsing ---

def _add_common_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--kubectl-bin",
        default="kubectl",
        help="Path or name of kubectl executable (default: kubectl)",
    )
    parser.add_argument(
        "--context",
        default=None,
        help="Explicit kubectl context name",
    )
    parser.add_argument(
        "--kubeconfig",
        default=None,
        help="Explicit path to kubeconfig file (must be regular, non-symlink, non-world-writable)",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=DEFAULT_TIMEOUT_SEC,
        help=f"Subprocess & API request timeout in seconds ({MIN_TIMEOUT_SEC}-{MAX_TIMEOUT_SEC}, default: {DEFAULT_TIMEOUT_SEC})",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit structured JSON output",
    )


def _add_namespace_scope_args(parser: argparse.ArgumentParser) -> None:
    scope = parser.add_mutually_exclusive_group()
    scope.add_argument(
        "-n",
        "--namespace",
        default=None,
        help="Target Kubernetes namespace (RFC 1123 DNS label)",
    )
    scope.add_argument(
        "-A",
        "--all-namespaces",
        action="store_true",
        default=False,
        help="Inspect resources across all namespaces",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="k8s-inspect.sh",
        description="Read-only-first operational diagnostics CLI for Kubernetes clusters.",
    )
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_cluster = sub.add_parser("cluster", help="Check kubectl context, version, and API server reachability")
    _add_common_args(p_cluster)

    p_nodes = sub.add_parser("nodes", help="Audit node Ready status, resource pressure, taints, and cordons")
    _add_common_args(p_nodes)
    p_nodes.add_argument("-l", "--selector", default=None, help="Label selector filter")

    p_pods = sub.add_parser("pods", help="Triage CrashLoopBackOff, OOMKilled, ImagePullBackOff, Pending, Evicted, and pod hygiene")
    _add_common_args(p_pods)
    _add_namespace_scope_args(p_pods)
    p_pods.add_argument("-l", "--selector", default=None, help="Label selector filter")
    p_pods.add_argument(
        "--restart-threshold",
        type=int,
        default=DEFAULT_RESTART_THRESHOLD,
        help=f"Restart count threshold for POD_HIGH_RESTARTS warning (default: {DEFAULT_RESTART_THRESHOLD})",
    )

    p_events = sub.add_parser("events", help="Inspect and categorize redacted Warning events")
    _add_common_args(p_events)
    _add_namespace_scope_args(p_events)
    p_events.add_argument(
        "--limit",
        type=int,
        default=DEFAULT_EVENT_LIMIT,
        help=f"Maximum number of events to return (1-{MAX_EVENT_LIMIT}, default: {DEFAULT_EVENT_LIMIT})",
    )
    p_events.add_argument(
        "--include-normal",
        action="store_true",
        default=False,
        help="Include Normal events in addition to Warning events",
    )

    p_workloads = sub.add_parser("workloads", help="Audit Deployments, StatefulSets, and DaemonSets")
    _add_common_args(p_workloads)
    _add_namespace_scope_args(p_workloads)

    p_storage = sub.add_parser("storage", help="Audit PersistentVolumeClaims and PersistentVolumes")
    _add_common_args(p_storage)
    _add_namespace_scope_args(p_storage)

    p_logs = sub.add_parser("logs", help="Read bounded, redacted pod logs with error categorization")
    _add_common_args(p_logs)
    p_logs.add_argument("--pod", required=True, help="Target pod name")
    p_logs.add_argument("-n", "--namespace", default=None, help="Target namespace")
    p_logs.add_argument("-c", "--container", default=None, help="Target container name")
    p_logs.add_argument(
        "--tail",
        type=int,
        default=DEFAULT_TAIL_LINES,
        help=f"Bounded tail lines (1-{MAX_TAIL_LINES}, default: {DEFAULT_TAIL_LINES})",
    )
    p_logs.add_argument("--since", default=None, help="Bounded relative time window (e.g. 30m, 1h, 120s)")
    p_logs.add_argument("--previous", action="store_true", default=False, help="Fetch logs from previous terminated container")
    p_logs.add_argument(
        "--max-samples",
        type=int,
        default=DEFAULT_MAX_SAMPLES,
        help=f"Maximum redacted error sample lines (1-{MAX_SAMPLES_CAP}, default: {DEFAULT_MAX_SAMPLES})",
    )

    p_preflight = sub.add_parser("rollout-preflight", help="Read-only rollout preflight across Deployments, PDBs, Nodes, and Events")
    _add_common_args(p_preflight)
    _add_namespace_scope_args(p_preflight)
    p_preflight.add_argument("--deployment", default=None, help="Specific Deployment name to audit")

    p_summary = sub.add_parser("summary", help="Aggregated read-only cluster health snapshot")
    _add_common_args(p_summary)
    _add_namespace_scope_args(p_summary)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        kubectl_bin = validate_kubectl_bin(args.kubectl_bin)
        timeout_sec = validate_bounded_int(
            args.timeout, "--timeout", MIN_TIMEOUT_SEC, MAX_TIMEOUT_SEC
        )
        context = validate_context_name(args.context) if args.context is not None else None
        namespace = (
            validate_dns_label(args.namespace, "--namespace")
            if getattr(args, "namespace", None) is not None
            else None
        )
        selector = (
            validate_label_selector(args.selector)
            if getattr(args, "selector", None) is not None
            else None
        )
        pod = (
            validate_resource_name(args.pod, "--pod")
            if getattr(args, "pod", None) is not None
            else None
        )
        container = (
            validate_dns_label(args.container, "--container")
            if getattr(args, "container", None) is not None
            else None
        )
        deployment = (
            validate_resource_name(args.deployment, "--deployment")
            if getattr(args, "deployment", None) is not None
            else None
        )
        since = (
            validate_since(args.since)
            if getattr(args, "since", None) is not None
            else None
        )
        if args.subcommand == "logs":
            tail = validate_bounded_int(args.tail, "--tail", 1, MAX_TAIL_LINES)
            max_samples = validate_bounded_int(
                args.max_samples, "--max-samples", 1, MAX_SAMPLES_CAP
            )
        elif args.subcommand == "events":
            limit = validate_bounded_int(args.limit, "--limit", 1, MAX_EVENT_LIMIT)
        elif args.subcommand == "pods":
            restart_threshold = validate_bounded_int(
                args.restart_threshold, "--restart-threshold", 1, MAX_RESTART_THRESHOLD
            )
        if args.subcommand == "rollout-preflight" and deployment and getattr(args, "all_namespaces", False):
            raise ValidationError("--deployment cannot be combined with --all-namespaces; pass --namespace")

        kubeconfig, kc_findings = resolve_kubeconfig_audit(args.kubeconfig)
    except ValidationError as exc:
        sys.stderr.write(f"error: {exc}\n")
        return EXIT_USAGE
    except KubeconfigSecurityError as exc:
        payload = {
            "command": args.subcommand,
            "ok": False,
            "status": "fail",
            "findings": [
                make_finding(
                    "critical",
                    "KUBECONFIG_UNSAFE",
                    str(exc),
                    "Use a regular, non-symlink kubeconfig file owned by you with mode 0600.",
                    resource=exc.path,
                )
            ],
        }
        if args.as_json:
            sys.stdout.write(json.dumps(payload, indent=2, sort_keys=False) + "\n")
        else:
            sys.stdout.write(format_human(payload))
        return EXIT_FAIL

    runner = KubectlRunner(
        kubectl_bin=kubectl_bin,
        context=context,
        kubeconfig=kubeconfig,
        timeout_sec=timeout_sec,
    )

    if args.subcommand == "cluster":
        payload, rc = cmd_cluster(runner, kc_findings)
    elif args.subcommand == "nodes":
        payload, rc = cmd_nodes(runner, kc_findings, selector=selector)
    elif args.subcommand == "pods":
        payload, rc = cmd_pods(
            runner,
            kc_findings,
            namespace=namespace,
            all_namespaces=args.all_namespaces,
            selector=selector,
            restart_threshold=restart_threshold,
        )
    elif args.subcommand == "events":
        payload, rc = cmd_events(
            runner,
            kc_findings,
            namespace=namespace,
            all_namespaces=args.all_namespaces,
            limit=limit,
            include_normal=args.include_normal,
        )
    elif args.subcommand == "workloads":
        payload, rc = cmd_workloads(
            runner,
            kc_findings,
            namespace=namespace,
            all_namespaces=args.all_namespaces,
        )
    elif args.subcommand == "storage":
        payload, rc = cmd_storage(
            runner,
            kc_findings,
            namespace=namespace,
            all_namespaces=args.all_namespaces,
        )
    elif args.subcommand == "logs":
        payload, rc = cmd_logs(
            runner,
            kc_findings,
            pod=pod or "",
            namespace=namespace,
            container=container,
            tail=tail,
            since=since,
            previous=args.previous,
            max_samples=max_samples,
        )
    elif args.subcommand == "rollout-preflight":
        payload, rc = cmd_rollout_preflight(
            runner,
            kc_findings,
            namespace=namespace,
            all_namespaces=args.all_namespaces,
            deployment=deployment,
        )
    elif args.subcommand == "summary":
        payload, rc = cmd_summary(
            runner,
            kc_findings,
            namespace=namespace,
            all_namespaces=args.all_namespaces,
        )
    else:
        sys.stderr.write(f"error: unknown subcommand: {args.subcommand}\n")
        return EXIT_USAGE

    if args.as_json:
        sys.stdout.write(json.dumps(payload, indent=2, sort_keys=False) + "\n")
    else:
        sys.stdout.write(format_human(payload))
    return rc


if __name__ == "__main__":
    sys.exit(main())
