#!/usr/bin/env python3
"""Read-only systemd diagnostics and offline unit safety checker (Python 3.8+ stdlib)."""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

MAX_FILE_BYTES = 16 * 1024 * 1024  # 16 MiB cap
CHUNK_BYTES = 64 * 1024
MAX_REDACT_LINE_LEN = 4096
MAX_DISPLAY_LINE_LEN = 300
DEFAULT_TIMEOUT = 10
MIN_TIMEOUT = 1
MAX_TIMEOUT = 300
DEFAULT_LINES = 50
DEFAULT_LIMIT = 20

SYSTEMD_UNAVAILABLE_MARKERS = (
    "system has not been booted with systemd",
    "failed to connect to bus",
    "failed to connect to system scope bus",
    "failed to connect to user scope bus",
    "failed to get d-bus connection",
    "failed to talk to init daemon",
    "running in chroot",
    "cannot be run in a chroot",
)

VALID_PRIORITIES = frozenset({
    "0", "1", "2", "3", "4", "5", "6", "7",
    "emerg", "alert", "crit", "err", "warning", "notice", "info", "debug",
})

SENSITIVE_EXACT_KEYS = frozenset({
    "password", "passwd", "pwd", "token", "secret", "apikey", "api_key", "api-key",
    "access_key", "access-key", "secret_key", "secret-key", "private_key", "private-key",
    "client_secret", "client-secret", "auth_token", "auth-token", "auth_key", "auth-key",
    "bearer", "cookie", "set-cookie", "session_id", "session-id", "session_token",
    "session-token", "pgpassword", "mysql_pwd", "redis_password", "db_pass", "db_password",
    "database_url", "dsn", "connection_string",
})

SENSITIVE_SUFFIX_TOKENS = (
    "password", "passwd", "pwd", "token", "secret", "apikey", "api_key", "access_key",
    "secret_key", "private_key", "auth_token", "auth_key", "cookie", "session_id",
    "session_token", "dsn", "database_url", "connection_string",
)

# Strictly linear-time, non-backtracking patterns (no nested quantifiers).
_URI_CRED_RE = re.compile(
    r"([A-Za-z][A-Za-z0-9+.-]{1,20}://[^/\s:@\"']{1,128}:)([^/\s@\"']{1,512})(@)"
)
_AUTH_DIGEST_RE = re.compile(r"(?i)(\bAuthorization\s*:\s*Digest\s+)([^\r\n]+)")
_AUTH_PREFIX_RE = re.compile(r"(?i)\bAuthorization\s*:\s*(?:Bearer|Basic|Token)\s+")
_BEARER_STANDALONE_RE = re.compile(r"(?i)(\bBearer\s+)([A-Za-z0-9._~+/=-]{8,})")
_COOKIE_HEADER_RE = re.compile(r"(?i)(\b(?:Set-)?Cookie\s*:\s*)([^\r\n]+)")
_KV_TOKEN_RE = re.compile(
    r'(?:(?P<q>["\'])(?P<qkey>[A-Za-z_][A-Za-z0-9_.-]{0,63})(?P=q)\s*:\s*'
    r'|(?P<key>[A-Za-z_][A-Za-z0-9_.-]{0,63})\s*(?P<sep>[:=])\s*)'
)

_SHOW_UNIT_PROPS = (
    "Id", "LoadState", "ActiveState", "SubState", "UnitFileState", "FragmentPath",
    "NeedDaemonReload", "MainPID", "ExecMainCode", "ExecMainStatus", "Result",
    "NRestarts", "Restart", "RestartUSec", "MemoryCurrent", "MemoryHigh", "MemoryMax",
    "MemoryPeak", "OOMPolicy", "TasksCurrent", "TasksMax", "CPUUsageNSec",
    "ActiveEnterTimestamp", "StateChangeTimestamp", "Environment", "EnvironmentFiles",
)

_VALID_UNIT_SUFFIXES = (
    ".service", ".socket", ".device", ".mount", ".automount",
    ".swap", ".target", ".path", ".timer", ".slice", ".scope",
)
_RESTART_LOOP_POLICIES = frozenset({"always", "on-failure", "on-abnormal", "on-abort", "on-watchdog"})
_TIMER_TRIGGER_KEYS = frozenset({
    "oncalendar", "onbootsec", "onunitactivesec", "onunitinactivesec",
    "onactivesec", "onstartupsec", "onclockchange", "ontimezonechange",
})
_ZERO_TIME_RE = re.compile(
    r"^(?:0+(?:\.0+)?)\s*(?:u?s|ms|sec|seconds?|min|minutes?|h|hr|hours?)?$", re.IGNORECASE
)


class ValidationError(ValueError):
    """Raised when CLI input fails security or format validation."""


class FileLimitError(ValueError):
    """Raised when a target file is unreadable, non-regular, or exceeds limits."""


class CmdResult:
    """Structured result from a hardened subprocess invocation."""

    def __init__(
        self,
        argv: List[str],
        returncode: int,
        stdout: str = "",
        stderr: str = "",
        *,
        missing: bool = False,
        timed_out: bool = False,
        error: Optional[str] = None,
    ) -> None:
        self.argv = argv
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr
        self.missing = missing
        self.timed_out = timed_out
        self.error = error


def _is_sensitive_key(key: str) -> bool:
    low = key.strip().lower()
    norm = low.replace("-", "_")
    if norm in SENSITIVE_EXACT_KEYS or low in SENSITIVE_EXACT_KEYS:
        return True
    parts = [p for p in norm.split("_") if p]
    if not parts:
        return False
    if parts[-1] in ("password", "passwd", "pwd", "token", "secret", "cookie", "dsn"):
        return True
    return any(norm == suf or norm.endswith("_" + suf) for suf in SENSITIVE_SUFFIX_TOKENS)


def _scan_quoted_end(text: str, start_idx: int, quote_ch: str) -> int:
    """Linear O(N) scan for closing quote with backslash escape handling."""
    i, n = start_idx, len(text)
    while i < n:
        ch = text[i]
        if ch == "\\":
            i += 2
            continue
        if ch == quote_ch:
            return i + 1
        i += 1
    return n


def _scan_unquoted_end(text: str, start_idx: int) -> int:
    """Linear O(N) scan for the end of an unquoted value token."""
    i, n = start_idx, len(text)
    while i < n and not text[i].isspace() and text[i] not in ";,)]}\"'":
        i += 1
    return i


def _redact_kv_line(line: str) -> str:
    """Single-pass O(N) redaction for sensitive key=value / key: value pairs."""
    out: List[str] = []
    pos, n = 0, len(line)
    while pos < n:
        match = _KV_TOKEN_RE.search(line, pos)
        if match is None:
            out.append(line[pos:])
            break
        key = match.group("qkey") or match.group("key") or ""
        if not _is_sensitive_key(key):
            out.append(line[pos : match.end()])
            pos = match.end()
            continue

        val_start = match.end()
        out.append(line[pos:val_start])

        # Preserve already-redacted placeholders idempotently without mangling "]".
        if line.startswith("[REDACTED]", val_start):
            out.append("[REDACTED]")
            pos = val_start + len("[REDACTED]")
            continue

        # Handle systemd Environment="PASSWORD=secret with spaces" where an
        # enclosing quote wraps KEY=VALUE.
        enclosing_quote: Optional[str] = None
        if (
            match.group("qkey") is None
            and match.group("sep") == "="
            and match.start() > 0
            and line[match.start() - 1] in ('"', "'")
        ):
            before = match.start() - 2
            if before < 0 or line[before] in ("=", " ", "\t", ",", ";"):
                enclosing_quote = line[match.start() - 1]

        if enclosing_quote is not None:
            end_q = _scan_quoted_end(line, val_start, enclosing_quote)
            out.append("[REDACTED]")
            if end_q > val_start and line[end_q - 1] == enclosing_quote:
                out.append(enclosing_quote)
            pos = end_q
            continue

        if val_start >= n:
            pos = n
            break

        if line[val_start] in ('"', "'"):
            pos = _scan_quoted_end(line, val_start + 1, line[val_start])
            out.append("[REDACTED]")
        else:
            val_end = _scan_unquoted_end(line, val_start)
            if val_end > val_start:
                out.append("[REDACTED]")
                pos = val_end
            else:
                pos = val_start

    return "".join(out)


def _redact_auth_headers(line: str) -> str:
    """Single-pass O(N) redaction for Authorization headers (quoted/escaped & Digest)."""
    s = _AUTH_DIGEST_RE.sub(r"\1[REDACTED]", line)
    out: List[str] = []
    pos, n = 0, len(s)
    while pos < n:
        match = _AUTH_PREFIX_RE.search(s, pos)
        if match is None:
            out.append(s[pos:])
            break
        val_start = match.end()
        out.append(s[pos:val_start])
        if s.startswith("[REDACTED]", val_start):
            out.append("[REDACTED]")
            pos = val_start + len("[REDACTED]")
            continue
        if val_start >= n:
            pos = n
            break
        if s[val_start] in ('"', "'"):
            pos = _scan_quoted_end(s, val_start + 1, s[val_start])
            out.append("[REDACTED]")
        else:
            val_end = _scan_unquoted_end(s, val_start)
            if val_end > val_start:
                out.append("[REDACTED]")
                pos = val_end
            else:
                pos = val_start
    return "".join(out)


def redact_secrets(text: str, *, max_input_len: int = MAX_REDACT_LINE_LEN) -> str:
    """Redact credentials in strict linear time without backtracking."""
    if not text:
        return ""
    redacted_lines: List[str] = []
    for raw_line in text.split("\n"):
        s = raw_line[:max_input_len]
        s = _redact_auth_headers(s)
        s = _BEARER_STANDALONE_RE.sub(r"\1[REDACTED]", s)
        s = _COOKIE_HEADER_RE.sub(r"\1[REDACTED]", s)
        s = _redact_kv_line(s)
        s = _URI_CRED_RE.sub(r"\1[REDACTED]\3", s)
        redacted_lines.append(s)
    return "\n".join(redacted_lines)


def _format_redacted_line(line: str, *, max_display_len: int = MAX_DISPLAY_LINE_LEN) -> str:
    """Bound to 4096 chars, redact secrets first, then slice to display limit."""
    clean = line[:-1] if line.endswith("\r") else line
    redacted = redact_secrets(clean[:MAX_REDACT_LINE_LEN], max_input_len=MAX_REDACT_LINE_LEN)
    return redacted[:max_display_len] if len(redacted) > max_display_len else redacted


def _split_lines_strict(text: str) -> List[str]:
    """Split text strictly on '\\n' (never str.splitlines())."""
    if not text:
        return []
    parts = text.split("\n")
    if parts and parts[-1] == "":
        parts.pop()
    return [part[:-1] if part.endswith("\r") else part for part in parts]


def _validate_arg(
    value: Optional[str],
    flag_name: str,
    *,
    allow_spaces: bool = False,
    forbid_slash: bool = False,
) -> Optional[str]:
    if value is None:
        return None
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise ValidationError(f"{flag_name} must not contain control characters")
    stripped = value.strip()
    if not stripped:
        raise ValidationError(f"{flag_name} must not be empty")
    if value.startswith("-") or stripped.startswith("-"):
        raise ValidationError(f"{flag_name} must not start with '-'")
    if not allow_spaces and any(ch.isspace() for ch in value):
        raise ValidationError(f"{flag_name} must not contain whitespace")
    if forbid_slash and "/" in value:
        raise ValidationError(f"{flag_name} must not contain '/'")
    return stripped


def _validate_priority(value: Optional[str]) -> Optional[str]:
    checked = _validate_arg(value, "--priority", allow_spaces=False)
    if checked is None:
        return None
    low = checked.lower()
    if ".." in low:
        parts = low.split("..")
        if len(parts) == 2 and parts[0] in VALID_PRIORITIES and parts[1] in VALID_PRIORITIES:
            return low
        raise ValidationError("--priority range must use valid syslog levels (e.g. err..emerg)")
    if low not in VALID_PRIORITIES:
        raise ValidationError("--priority must be a valid syslog level (0-7 or emerg..debug)")
    return low


def _validate_timeout(timeout: int) -> int:
    if isinstance(timeout, bool) or not isinstance(timeout, int):
        raise ValidationError("--timeout must be an integer")
    if timeout < MIN_TIMEOUT or timeout > MAX_TIMEOUT:
        raise ValidationError(f"--timeout must be between {MIN_TIMEOUT} and {MAX_TIMEOUT} seconds")
    return timeout


def _normalize_unit_name(unit: str) -> str:
    low = unit.lower()
    if any(low.endswith(suffix) for suffix in _VALID_UNIT_SUFFIXES):
        return unit
    return f"{unit}.service"


def _run_cmd(argv: Sequence[str], *, timeout: int = DEFAULT_TIMEOUT) -> CmdResult:
    """Run a read-only subprocess with LC_ALL=C, LANG=C, shell=False, stdin=DEVNULL."""
    cmd = list(argv)
    env = os.environ.copy()
    env.update({"LC_ALL": "C", "LANG": "C", "SYSTEMD_PAGER": "", "SYSTEMD_COLORS": "0"})
    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL,
            shell=False,
            timeout=timeout,
            env=env,
        )
    except FileNotFoundError:
        return CmdResult(cmd, 127, "", f"command not found: {cmd[0]}", missing=True, error="not_found")
    except PermissionError as exc:
        return CmdResult(cmd, 126, "", str(exc), error="permission_denied")
    except subprocess.TimeoutExpired:
        return CmdResult(cmd, 124, "", f"command timed out after {timeout}s", timed_out=True, error="timeout")
    except OSError as exc:
        return CmdResult(cmd, 127, "", str(exc), error="os_error")

    return CmdResult(
        cmd,
        proc.returncode,
        proc.stdout.decode("utf-8", errors="replace") if proc.stdout else "",
        proc.stderr.decode("utf-8", errors="replace") if proc.stderr else "",
    )


def _is_systemd_unavailable(res: CmdResult) -> bool:
    if res.missing:
        return True
    combined = f"{res.stderr}\n{res.stdout}".lower()
    return any(marker in combined for marker in SYSTEMD_UNAVAILABLE_MARKERS)


def _unavailable_reason(res: CmdResult) -> str:
    raw = (res.stderr or res.stdout or res.error or "systemd unavailable").strip()
    lines = _split_lines_strict(raw)
    return _format_redacted_line(lines[0] if lines else "systemd unavailable", max_display_len=240)


def _systemctl_base(args: argparse.Namespace) -> List[str]:
    return [args.systemctl_bin, "--user"] if args.user else [args.systemctl_bin]


def _journalctl_base(args: argparse.Namespace) -> List[str]:
    return [args.journalctl_bin, "--user"] if args.user else [args.journalctl_bin]


def read_bounded_file(path_str: str, *, max_bytes: int = MAX_FILE_BYTES) -> str:
    """Read a regular UTF-8 file in O(N) chunks capped at max_bytes."""
    checked = _validate_arg(path_str, "--file", allow_spaces=True)
    assert checked is not None
    try:
        st = os.stat(checked)
    except OSError as exc:
        raise FileLimitError(f"cannot access file '{checked}': {exc.strerror or exc}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise FileLimitError(f"path is not a regular file: '{checked}'")
    if st.st_size > max_bytes:
        raise FileLimitError(f"file exceeds {max_bytes} byte safety limit ({st.st_size} bytes)")

    chunks: List[bytes] = []
    total = 0
    try:
        with open(checked, "rb") as fh:
            if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                raise FileLimitError(f"path is not a regular file: '{checked}'")
            while True:
                data = fh.read(min(CHUNK_BYTES, max_bytes - total + 1))
                if not data:
                    break
                total += len(data)
                if total > max_bytes:
                    raise FileLimitError(f"file exceeds {max_bytes} byte safety limit")
                chunks.append(data)
    except FileLimitError:
        raise
    except OSError as exc:
        raise FileLimitError(f"failed reading file '{checked}': {exc.strerror or exc}") from exc
    return b"".join(chunks).decode("utf-8", errors="replace")


def read_tail_lines(
    path_str: str,
    max_lines: int,
    *,
    max_bytes: int = MAX_FILE_BYTES,
) -> Tuple[List[str], bool]:
    """Read up to max_lines from EOF in O(N) bounded chunks (16 MiB cap).

    Splits strictly on '\\n' (never str.splitlines()). Returns [] if max_lines <= 0.
    """
    checked = _validate_arg(path_str, "--log-file", allow_spaces=True)
    assert checked is not None
    if max_lines <= 0:
        return ([], False)
    try:
        st = os.stat(checked)
    except OSError as exc:
        raise FileLimitError(f"cannot access log file '{checked}': {exc.strerror or exc}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise FileLimitError(f"log path is not a regular file: '{checked}'")

    chunks_rev: List[bytes] = []
    bytes_read, newline_count, capped = 0, 0, False
    try:
        with open(checked, "rb") as fh:
            if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                raise FileLimitError(f"log path is not a regular file: '{checked}'")
            fh.seek(0, os.SEEK_END)
            pos = fh.tell()
            while pos > 0 and bytes_read < max_bytes and newline_count <= max_lines:
                step = min(CHUNK_BYTES, pos, max_bytes - bytes_read)
                pos -= step
                fh.seek(pos, os.SEEK_SET)
                data = fh.read(step)
                if not data:
                    break
                chunks_rev.append(data)
                bytes_read += len(data)
                newline_count += data.count(b"\n")
            capped = pos > 0 and bytes_read >= max_bytes and newline_count <= max_lines
            hit_mid_file = pos > 0
    except FileLimitError:
        raise
    except OSError as exc:
        raise FileLimitError(f"failed reading log file '{checked}': {exc.strerror or exc}") from exc

    chunks_rev.reverse()
    lines = _split_lines_strict(b"".join(chunks_rev).decode("utf-8", errors="replace"))
    if hit_mid_file and lines and (len(lines) > max_lines or capped):
        lines = lines[1:]
    return (lines[-max_lines:], capped)


def _parse_show_output(stdout: str) -> Dict[str, str]:
    props: Dict[str, str] = {}
    for line in _split_lines_strict(stdout):
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        if not key:
            continue
        limit = MAX_REDACT_LINE_LEN if key == "Environment" else MAX_DISPLAY_LINE_LEN
        props[key] = _format_redacted_line(val, max_display_len=limit)
    return props


def _parse_int_or_none(value: Optional[str]) -> Optional[int]:
    if value is None:
        return None
    stripped = value.strip()
    if not stripped or stripped in ("infinity", "[not set]", "18446744073709551615"):
        return None
    try:
        return int(stripped)
    except ValueError:
        return None


def _get_systemd_version(args: argparse.Namespace) -> Optional[str]:
    res = _run_cmd([args.systemctl_bin, "--version"], timeout=args.timeout)
    if res.returncode != 0:
        return None
    lines = _split_lines_strict(res.stdout)
    return _format_redacted_line(lines[0], max_display_len=120) if lines else None


def do_status(args: argparse.Namespace) -> Tuple[Dict[str, Any], int]:
    unit = _validate_arg(args.unit, "--unit", allow_spaces=False, forbid_slash=True)
    timeout = _validate_timeout(args.timeout)
    warnings: List[str] = []

    sys_res = _run_cmd(_systemctl_base(args) + ["is-system-running"], timeout=timeout)
    if _is_systemd_unavailable(sys_res):
        reason = _unavailable_reason(sys_res)
        warnings.append(f"systemd is unavailable in this environment ({reason})")
        payload: Dict[str, Any] = {
            "command": "status",
            "ok": True,
            "systemd": {"available": False, "state": "unavailable", "reason": reason, "version": _get_systemd_version(args)},
            "warnings": warnings,
        }
        if unit is not None:
            payload["unit"] = {"name": unit, "available": False, "state": "unavailable", "reason": reason}
        return payload, 0

    sys_lines = _split_lines_strict(sys_res.stdout)
    if sys_res.timed_out or sys_res.error or (sys_res.returncode != 0 and not sys_lines):
        err = _unavailable_reason(sys_res)
        warnings.append(err)
        err_payload: Dict[str, Any] = {
            "command": "status",
            "ok": False,
            "systemd": {"available": True, "state": "error", "reason": err},
            "error": err,
            "warnings": warnings,
        }
        if unit is not None:
            err_payload["unit"] = {"name": unit, "available": False, "state": "error", "reason": err}
        return err_payload, 1

    sys_state = sys_lines[0].strip() if sys_lines else "unknown"
    systemd_info: Dict[str, Any] = {"available": True, "state": sys_state, "version": _get_systemd_version(args)}

    if unit is None:
        ok = sys_state in ("running", "starting")
        if not ok:
            warnings.append(f"system manager state is '{sys_state}'")
        return {"command": "status", "ok": ok, "systemd": systemd_info, "warnings": warnings}, (0 if ok else 1)

    active_res = _run_cmd(_systemctl_base(args) + ["is-active", "--", unit], timeout=timeout)
    if _is_systemd_unavailable(active_res):
        reason = _unavailable_reason(active_res)
        warnings.append(f"systemd became unavailable ({reason})")
        return (
            {
                "command": "status",
                "ok": True,
                "systemd": {"available": False, "state": "unavailable", "reason": reason},
                "unit": {"name": unit, "available": False, "state": "unavailable", "reason": reason},
                "warnings": warnings,
            },
            0,
        )

    active_lines = _split_lines_strict(active_res.stdout)
    active_state = active_lines[0].strip() if active_lines else "unknown"
    show_res = _run_cmd(
        _systemctl_base(args) + ["show", "--no-pager", "-p", ",".join(_SHOW_UNIT_PROPS), "--", unit],
        timeout=timeout,
    )
    props = _parse_show_output(show_res.stdout) if show_res.returncode == 0 else {}

    load_state = props.get("LoadState", "unknown")
    sub_state = props.get("SubState", "unknown")
    n_restarts = _parse_int_or_none(props.get("NRestarts"))
    mem_cur = _parse_int_or_none(props.get("MemoryCurrent"))
    mem_max = _parse_int_or_none(props.get("MemoryMax"))
    result_val = props.get("Result", "")

    unit_ok = active_state in ("active", "reloading") and load_state != "not-found"
    if load_state == "not-found":
        warnings.append(f"unit '{unit}' is not found (LoadState=not-found)")
    elif not unit_ok:
        warnings.append(f"unit '{unit}' is {active_state} (sub={sub_state}, result={result_val or 'n/a'})")
    if n_restarts is not None and n_restarts >= 3:
        warnings.append(f"unit '{unit}' has restarted {n_restarts} times (possible restart loop)")
    if result_val == "oom-kill" or props.get("ExecMainStatus") == "137":
        warnings.append(f"unit '{unit}' shows OOM-kill / SIGKILL signal (Result={result_val}, status={props.get('ExecMainStatus', '')})")
    if props.get("NeedDaemonReload") == "yes":
        warnings.append(f"unit '{unit}' changed on disk; daemon-reload needed before reload/restart")
    if mem_cur is not None and mem_max is not None and mem_max > 0 and (mem_cur * 100.0 / mem_max) >= 85.0:
        warnings.append(f"unit '{unit}' memory usage is {(mem_cur * 100.0 / mem_max):.1f}% of MemoryMax")

    unit_info: Dict[str, Any] = {
        "name": props.get("Id") or unit,
        "available": True,
        "state": active_state,
        "load_state": load_state,
        "sub_state": sub_state,
        "unit_file_state": props.get("UnitFileState", ""),
        "fragment_path": props.get("FragmentPath", ""),
        "need_daemon_reload": props.get("NeedDaemonReload") == "yes",
        "main_pid": _parse_int_or_none(props.get("MainPID")),
        "result": result_val,
        "exec_main_code": props.get("ExecMainCode", ""),
        "exec_main_status": props.get("ExecMainStatus", ""),
        "n_restarts": n_restarts,
        "restart_policy": props.get("Restart", ""),
        "restart_usec": props.get("RestartUSec", ""),
        "cgroup": {
            "memory_current_bytes": mem_cur,
            "memory_high_bytes": _parse_int_or_none(props.get("MemoryHigh")),
            "memory_max_bytes": mem_max,
            "memory_peak_bytes": _parse_int_or_none(props.get("MemoryPeak")),
            "oom_policy": props.get("OOMPolicy", ""),
            "tasks_current": _parse_int_or_none(props.get("TasksCurrent")),
            "tasks_max": _parse_int_or_none(props.get("TasksMax")),
        },
        "environment_redacted": props.get("Environment", ""),
        "environment_files": props.get("EnvironmentFiles", ""),
    }
    return {"command": "status", "ok": unit_ok, "systemd": systemd_info, "unit": unit_info, "warnings": warnings}, (0 if unit_ok else 1)


def do_failed(args: argparse.Namespace) -> Tuple[Dict[str, Any], int]:
    timeout = _validate_timeout(args.timeout)
    limit = max(0, int(args.limit))
    warnings: List[str] = []

    res = _run_cmd(
        _systemctl_base(args) + ["list-units", "--failed", "--no-legend", "--no-pager", "--plain"],
        timeout=timeout,
    )
    if _is_systemd_unavailable(res):
        reason = _unavailable_reason(res)
        warnings.append(f"systemd is unavailable in this environment ({reason})")
        return (
            {
                "command": "failed", "ok": True,
                "systemd": {"available": False, "state": "unavailable", "reason": reason},
                "failed_count": 0, "units": [], "warnings": warnings,
            },
            0,
        )
    if res.returncode != 0:
        err = _unavailable_reason(res)
        return (
            {"command": "failed", "ok": False, "systemd": {"available": True, "state": "error"}, "failed_count": 0, "units": [], "error": err, "warnings": [err]},
            1,
        )

    parsed: List[Dict[str, Any]] = []
    for line in _split_lines_strict(res.stdout):
        parts = line.strip().split(None, 4)
        if len(parts) < 4:
            continue
        parsed.append({
            "unit": parts[0], "load": parts[1], "active": parts[2], "sub": parts[3],
            "description": _format_redacted_line(parts[4], max_display_len=200) if len(parts) > 4 else "",
        })

    shown = parsed[:limit] if limit > 0 else []
    for entry in shown:
        uname = entry["unit"]
        if uname.startswith("-") or "/" in uname or "\x00" in uname:
            continue
        dres = _run_cmd(
            _systemctl_base(args) + ["show", "--no-pager", "-p", "Result,NRestarts,ExecMainStatus,MemoryCurrent,MemoryMax,OOMPolicy", "--", uname],
            timeout=timeout,
        )
        if dres.returncode == 0:
            dprops = _parse_show_output(dres.stdout)
            n_res = _parse_int_or_none(dprops.get("NRestarts"))
            rval, estatus = dprops.get("Result", ""), dprops.get("ExecMainStatus", "")
            entry.update({
                "result": rval,
                "n_restarts": n_res,
                "exec_main_status": estatus,
                "oom_killed": rval == "oom-kill" or estatus == "137",
                "restart_loop": (n_res is not None and n_res >= 3) or rval == "start-limit-hit",
            })
            if entry["oom_killed"]:
                warnings.append(f"{uname}: OOM-kill / SIGKILL detected (Result={rval}, status={estatus})")
            if entry["restart_loop"]:
                warnings.append(f"{uname}: restart loop detected (NRestarts={n_res}, Result={rval})")

    total_failed = len(parsed)
    if total_failed > len(shown):
        warnings.append(f"showing {len(shown)} of {total_failed} failed units (--limit {limit})")
    ok = total_failed == 0
    return (
        {
            "command": "failed", "ok": ok,
            "systemd": {"available": True, "state": "degraded" if total_failed else "running"},
            "failed_count": total_failed, "units": shown, "warnings": warnings,
        },
        0 if ok else 1,
    )


def _parse_timers_lines(stdout: str) -> List[Dict[str, Any]]:
    timers: List[Dict[str, Any]] = []
    for raw in _split_lines_strict(stdout):
        tokens = raw.strip().split()
        if len(tokens) < 2:
            continue
        unit_idx = next((i for i in range(len(tokens) - 1, -1, -1) if tokens[i].endswith(".timer")), -1)
        if unit_idx == -1:
            continue
        prefix = " ".join(tokens[:unit_idx])
        timers.append({
            "unit": tokens[unit_idx],
            "activates": tokens[unit_idx + 1] if unit_idx + 1 < len(tokens) else "n/a",
            "schedule_summary": _format_redacted_line(prefix, max_display_len=160),
            "scheduled": not (prefix.startswith("n/a") or prefix.startswith("-")),
        })
    return timers


def do_timers(args: argparse.Namespace) -> Tuple[Dict[str, Any], int]:
    timeout = _validate_timeout(args.timeout)
    limit = max(0, int(args.limit))
    warnings: List[str] = []

    res = _run_cmd(
        _systemctl_base(args) + ["list-timers", "--all", "--no-legend", "--no-pager", "--plain"],
        timeout=timeout,
    )
    if _is_systemd_unavailable(res):
        reason = _unavailable_reason(res)
        warnings.append(f"systemd is unavailable in this environment ({reason})")
        return (
            {
                "command": "timers", "ok": True,
                "systemd": {"available": False, "state": "unavailable", "reason": reason},
                "timer_count": 0, "unscheduled_count": 0, "timers": [], "warnings": warnings,
            },
            0,
        )
    if res.returncode != 0:
        err = _unavailable_reason(res)
        return (
            {"command": "timers", "ok": False, "systemd": {"available": True, "state": "error"}, "timer_count": 0, "unscheduled_count": 0, "timers": [], "error": err, "warnings": [err]},
            1,
        )

    timers = _parse_timers_lines(res.stdout)
    unscheduled = [t["unit"] for t in timers if not t["scheduled"]]
    if unscheduled:
        warnings.append(f"{len(unscheduled)} timer(s) have no next elapse time (n/a)")
    shown = timers[:limit] if limit > 0 else []
    if len(timers) > len(shown):
        warnings.append(f"showing {len(shown)} of {len(timers)} timers (--limit {limit})")
    return (
        {
            "command": "timers", "ok": True, "systemd": {"available": True, "state": "running"},
            "timer_count": len(timers), "unscheduled_count": len(unscheduled),
            "timers": shown, "warnings": warnings,
        },
        0,
    )


def _scan_journal_signals(lines: Sequence[str]) -> Dict[str, int]:
    err_hits, oom_hits, restart_hits = 0, 0, 0
    for ln in lines:
        low = ln.lower()
        if "oom-kill" in low or "out of memory" in low or "killed process" in low:
            oom_hits += 1
        if "start request repeated too quickly" in low or "failed with result" in low:
            restart_hits += 1
        if any(tok in low for tok in ("error", "crit", "emerg", "fatal")):
            err_hits += 1
    return {"error_like_lines": err_hits, "oom_signals": oom_hits, "restart_limit_signals": restart_hits}


def do_journal(args: argparse.Namespace) -> Tuple[Dict[str, Any], int]:
    unit = _validate_arg(args.unit, "--unit", allow_spaces=False, forbid_slash=True)
    since = _validate_arg(args.since, "--since", allow_spaces=True)
    priority = _validate_priority(args.priority)
    log_file = _validate_arg(args.log_file, "--log-file", allow_spaces=True)
    timeout = _validate_timeout(args.timeout)
    max_lines = int(args.lines)
    warnings: List[str] = []

    if log_file is not None:
        try:
            raw_lines, capped = read_tail_lines(log_file, max_lines, max_bytes=MAX_FILE_BYTES)
        except FileLimitError as exc:
            err = redact_secrets(str(exc))
            return ({"command": "journal", "ok": False, "source": "file", "log_file": log_file, "line_count": 0, "lines": [], "error": err, "warnings": [err]}, 1)
        redacted = [_format_redacted_line(ln) for ln in raw_lines]
        if capped:
            warnings.append("log tail hit 16 MiB bounded read cap")
        return (
            {
                "command": "journal", "ok": True, "source": "file", "log_file": log_file,
                "line_count": len(redacted), "capped_16mib": capped,
                "signals": _scan_journal_signals(redacted), "lines": redacted, "warnings": warnings,
            },
            0,
        )

    if max_lines <= 0:
        return (
            {
                "command": "journal", "ok": True, "source": "journalctl", "unit": unit, "line_count": 0,
                "signals": {"error_like_lines": 0, "oom_signals": 0, "restart_limit_signals": 0},
                "lines": [], "warnings": [],
            },
            0,
        )

    cmd = _journalctl_base(args) + ["--no-pager", "-n", str(max_lines), "--output=short-iso"]
    if since is not None:
        cmd.extend(["--since", since])
    if priority is not None:
        cmd.extend(["-p", priority])
    if unit is not None:
        norm = _normalize_unit_name(unit)
        # Always terminate options with "--" before unit match expressions.
        if args.user:
            cmd.extend(["--", f"_SYSTEMD_USER_UNIT={norm}", "+", f"USER_UNIT={norm}"])
        else:
            cmd.extend(["--", f"_SYSTEMD_UNIT={norm}", "+", f"UNIT={norm}"])

    res = _run_cmd(cmd, timeout=timeout)
    if _is_systemd_unavailable(res):
        reason = _unavailable_reason(res)
        warnings.append(f"journalctl is unavailable in this environment ({reason})")
        return (
            {
                "command": "journal", "ok": True, "source": "journalctl",
                "systemd": {"available": False, "state": "unavailable", "reason": reason},
                "unit": unit, "line_count": 0,
                "signals": {"error_like_lines": 0, "oom_signals": 0, "restart_limit_signals": 0},
                "lines": [], "warnings": warnings,
            },
            0,
        )
    if res.returncode != 0:
        err = _unavailable_reason(res)
        return ({"command": "journal", "ok": False, "source": "journalctl", "unit": unit, "line_count": 0, "lines": [], "error": err, "warnings": [err]}, 1)

    redacted = [_format_redacted_line(ln) for ln in _split_lines_strict(res.stdout)[-max_lines:]]
    signals = _scan_journal_signals(redacted)
    if signals["oom_signals"] > 0:
        warnings.append(f"detected {signals['oom_signals']} OOM-related journal line(s)")
    if signals["restart_limit_signals"] > 0:
        warnings.append(f"detected {signals['restart_limit_signals']} restart-limit/failure line(s)")
    return (
        {
            "command": "journal", "ok": True, "source": "journalctl",
            "systemd": {"available": True, "state": "available"}, "unit": unit,
            "line_count": len(redacted), "signals": signals, "lines": redacted, "warnings": warnings,
        },
        0,
    )


def _parse_unit_directives(text: str) -> Tuple[List[str], Dict[str, List[Tuple[int, str, str]]]]:
    """Parse systemd INI unit content in strict O(N) using '\\n' line splits."""
    lines = _split_lines_strict(text)
    sections_order: List[str] = []
    sections: Dict[str, List[Tuple[int, str, str]]] = {}
    current_section: Optional[str] = None
    idx, total = 0, len(lines)

    while idx < total:
        line_no = idx + 1
        raw = lines[idx].strip()
        idx += 1
        if not raw or raw.startswith(("#", ";")):
            continue
        continuing = raw.endswith("\\")
        parts = [raw[:-1] if continuing else raw]
        while continuing and idx < total:
            nxt = lines[idx].strip()
            idx += 1
            if nxt.startswith(("#", ";")):
                continue
            if nxt.endswith("\\"):
                parts.append(nxt[:-1])
                continuing = True
            else:
                parts.append(nxt)
                continuing = False
        joined = " ".join(p for p in parts if p)
        if joined.startswith("[") and joined.endswith("]") and len(joined) > 2:
            sec = joined[1:-1].strip()
            if sec not in sections:
                sections[sec] = []
                sections_order.append(sec)
            current_section = sec
        elif current_section is not None and "=" in joined:
            key, val = joined.split("=", 1)
            sections[current_section].append((line_no, key.strip(), val.strip()))
    return sections_order, sections


def _is_dropin_file(unit_path: str) -> bool:
    p = Path(unit_path)
    return p.name.lower().endswith(".conf") or p.parent.name.lower().endswith(".d")


def _extract_exec_binary(exec_value: str) -> str:
    val = exec_value.strip()
    while val and val[0] in ("-", "@", "+", "!", ":"):
        val = val[1:]
    val = val.lstrip()
    if not val:
        return ""
    if val[0] in ('"', "'"):
        end = _scan_quoted_end(val, 1, val[0])
        return val[1 : end - 1] if end > 1 and val[end - 1] == val[0] else val[1:]
    return val.split(None, 1)[0]


def _environment_has_secret(env_value: str) -> bool:
    bounded = env_value[:MAX_REDACT_LINE_LEN]
    return redact_secrets(bounded) != bounded


def _audit_unit_content(unit_path: str, content: str) -> Tuple[List[Dict[str, Any]], List[str]]:
    findings: List[Dict[str, Any]] = []
    sections_order, sections = _parse_unit_directives(content)
    lower_name = Path(unit_path).name.lower()
    is_dropin = _is_dropin_file(unit_path)

    if not sections_order:
        findings.append({"severity": "error", "code": "MISSING_SECTIONS", "line": 1, "message": "unit file contains no valid [Section] headers"})
        return findings, sections_order

    if "Service" in sections or lower_name.endswith(".service"):
        exec_starts: List[Tuple[int, str]] = []
        exec_stops: List[Tuple[int, str]] = []
        service_type: Optional[str] = None
        restart_policy: Optional[Tuple[int, str]] = None
        restart_sec: Optional[Tuple[int, str]] = None
        has_user = False

        for line_no, key, val in sections.get("Service", []):
            lkey = key.lower()
            if lkey == "execstart":
                if val:
                    exec_starts.append((line_no, val))
                else:
                    exec_starts.clear()
            elif lkey == "execstop":
                if val:
                    exec_stops.append((line_no, val))
                else:
                    exec_stops.clear()
            elif lkey == "type":
                service_type = val.lower() if val else None
            elif lkey == "restart":
                restart_policy = (line_no, val.lower()) if val else None
            elif lkey == "restartsec":
                restart_sec = (line_no, val) if val else None
            elif lkey == "user" and val:
                has_user = True
            elif lkey == "killmode" and val.lower() == "none":
                findings.append({"severity": "warning", "code": "DEPRECATED_KILL_MODE", "line": line_no, "message": "KillMode=none is deprecated and leaves orphaned processes"})
            elif lkey == "environment" and val and _environment_has_secret(val):
                snippet = _format_redacted_line(val, max_display_len=160)
                findings.append({
                    "severity": "warning", "code": "SECRET_IN_ENVIRONMENT", "line": line_no,
                    "message": f"inline secret detected in Environment= ({snippet}); use chmod 0600 EnvironmentFile= or LoadCredential=",
                })

        if not exec_starts:
            oneshot_stop_only = service_type == "oneshot" and bool(exec_stops)
            if not is_dropin and not oneshot_stop_only:
                findings.append({"severity": "error", "code": "MISSING_EXEC_START", "line": 1, "message": "[Service] section is missing a non-empty ExecStart= directive"})
        else:
            for line_no, cmd_val in exec_starts:
                binary = _extract_exec_binary(cmd_val)
                if binary and not binary.startswith("/"):
                    findings.append({
                        "severity": "error", "code": "RELATIVE_EXEC_START", "line": line_no,
                        "message": f"ExecStart binary '{_format_redacted_line(binary, max_display_len=120)}' must be an absolute path",
                    })

        if service_type == "oneshot" and restart_policy is not None and restart_policy[1] in ("always", "on-success"):
            findings.append({
                "severity": "error", "code": "INVALID_ONESHOT_RESTART", "line": restart_policy[0],
                "message": f"Type=oneshot is incompatible with Restart={restart_policy[1]}",
            })

        if restart_policy is not None and restart_policy[1] in _RESTART_LOOP_POLICIES:
            if restart_sec is None or _ZERO_TIME_RE.match(restart_sec[1]):
                findings.append({
                    "severity": "warning", "code": "UNSAFE_RESTART_NO_DELAY", "line": restart_policy[0],
                    "message": f"Restart={restart_policy[1]} without a non-zero RestartSec= risks a hot crash/restart loop",
                })

        if not is_dropin and not has_user and "Service" in sections:
            findings.append({"severity": "info", "code": "IMPLICIT_ROOT_USER", "line": 1, "message": "[Service] does not specify User=; daemon runs as root by default"})

    if not is_dropin and ("Timer" in sections or lower_name.endswith(".timer")):
        has_trigger = any(key.lower() in _TIMER_TRIGGER_KEYS and val for _, key, val in sections.get("Timer", []))
        if not has_trigger:
            findings.append({"severity": "error", "code": "TIMER_MISSING_TRIGGER", "line": 1, "message": "[Timer] section is missing an OnCalendar= or monotonic On*Sec= trigger"})

    return findings, sections_order


def do_unit_check(args: argparse.Namespace) -> Tuple[Dict[str, Any], int]:
    file_arg = _validate_arg(args.file, "--file", allow_spaces=True)
    unit_arg = _validate_arg(args.unit, "--unit", allow_spaces=False, forbid_slash=True)
    timeout = _validate_timeout(args.timeout)
    warnings: List[str] = []

    target_file = file_arg
    if target_file is None:
        if unit_arg is None:
            raise ValidationError("unit-check requires --file <path> or --unit <unit>")
        fp_res = _run_cmd(
            _systemctl_base(args) + ["show", "--no-pager", "-p", "FragmentPath", "--", unit_arg],
            timeout=timeout,
        )
        if _is_systemd_unavailable(fp_res):
            reason = _unavailable_reason(fp_res)
            return (
                {
                    "command": "unit-check", "ok": False,
                    "systemd": {"available": False, "state": "unavailable", "reason": reason},
                    "error": f"cannot resolve --unit without systemd ({reason}); pass --file <path> for offline checks",
                    "warnings": [reason],
                },
                1,
            )
        if fp_res.timed_out or fp_res.error or fp_res.returncode != 0:
            err = _unavailable_reason(fp_res)
            return (
                {
                    "command": "unit-check", "ok": False, "unit": unit_arg,
                    "systemd": {"available": True, "state": "error", "reason": err},
                    "error": f"failed to query FragmentPath for '{unit_arg}': {err}",
                    "warnings": [err],
                },
                1,
            )
        target_file = ""
        for ln in _split_lines_strict(fp_res.stdout):
            if ln.startswith("FragmentPath="):
                target_file = ln[len("FragmentPath="):].strip()
                break
        if not target_file:
            err = f"unit '{unit_arg}' has no FragmentPath on disk"
            return ({"command": "unit-check", "ok": False, "unit": unit_arg, "error": err, "warnings": [err]}, 1)

    try:
        content = read_bounded_file(target_file, max_bytes=MAX_FILE_BYTES)
    except FileLimitError as exc:
        err = redact_secrets(str(exc))
        return ({"command": "unit-check", "ok": False, "file": target_file, "findings": [], "error": err, "warnings": [err]}, 1)

    is_dropin = _is_dropin_file(target_file)
    findings, sections_order = _audit_unit_content(target_file, content)
    error_count = sum(1 for f in findings if f["severity"] == "error")
    warning_count = sum(1 for f in findings if f["severity"] == "warning")

    verify_info: Dict[str, Any] = {"available": False, "state": "skipped", "output": []}
    verify_ok = True
    if is_dropin:
        verify_info = {
            "available": False,
            "state": "skipped",
            "reason": "drop-in override fragment; verify the parent unit instead (systemd-analyze verify -- <parent>.service)",
            "output": [],
        }
    elif not args.offline:
        analyze_base = [args.systemd_analyze_bin, "--user"] if args.user else [args.systemd_analyze_bin]
        vres = _run_cmd(analyze_base + ["verify", "--", target_file], timeout=timeout)
        if _is_systemd_unavailable(vres):
            reason = _unavailable_reason(vres)
            verify_info = {"available": False, "state": "unavailable", "reason": reason, "output": []}
            warnings.append(f"systemd-analyze verify unavailable ({reason}); static audit completed offline")
        else:
            out_lines = [
                _format_redacted_line(ln)
                for ln in _split_lines_strict(f"{vres.stdout}\n{vres.stderr}")
                if ln.strip()
            ][:50]
            verify_ok = vres.returncode == 0
            verify_info = {"available": True, "state": "passed" if verify_ok else "failed", "returncode": vres.returncode, "output": out_lines}
            if not verify_ok:
                warnings.append(f"systemd-analyze verify exited with status {vres.returncode}")

    ok = error_count == 0 and verify_ok
    return (
        {
            "command": "unit-check", "ok": ok, "file": target_file, "is_dropin": is_dropin,
            "sections": sections_order, "error_count": error_count, "warning_count": warning_count,
            "findings": findings, "systemd_analyze_verify": verify_info, "warnings": warnings,
        },
        0 if ok else 1,
    )


def do_boot(args: argparse.Namespace) -> Tuple[Dict[str, Any], int]:
    timeout = _validate_timeout(args.timeout)
    limit = max(0, int(args.limit))
    warnings: List[str] = []
    base = [args.systemd_analyze_bin, "--user"] if args.user else [args.systemd_analyze_bin]

    time_res = _run_cmd(base + ["time"], timeout=timeout)
    if _is_systemd_unavailable(time_res):
        reason = _unavailable_reason(time_res)
        warnings.append(f"systemd-analyze is unavailable in this environment ({reason})")
        return (
            {
                "command": "boot", "ok": True,
                "systemd": {"available": False, "state": "unavailable", "reason": reason},
                "boot_time": None, "blame": [], "critical_chain": [], "warnings": warnings,
            },
            0,
        )
    if time_res.returncode != 0:
        err = _unavailable_reason(time_res)
        return ({"command": "boot", "ok": False, "systemd": {"available": True, "state": "error"}, "boot_time": None, "blame": [], "critical_chain": [], "error": err, "warnings": [err]}, 1)

    time_lines = [_format_redacted_line(ln) for ln in _split_lines_strict(time_res.stdout) if ln.strip()]
    blame_items: List[Dict[str, str]] = []
    blame_res = _run_cmd(base + ["blame", "--no-pager"], timeout=timeout)
    if blame_res.returncode == 0 and limit > 0:
        for ln in _split_lines_strict(blame_res.stdout):
            parts = ln.strip().rsplit(None, 1)
            if len(parts) == 2:
                blame_items.append({"duration": _format_redacted_line(parts[0], max_display_len=40), "unit": _format_redacted_line(parts[1], max_display_len=160)})
            if len(blame_items) >= limit:
                break

    chain_res = _run_cmd(base + ["critical-chain", "--no-pager"], timeout=timeout)
    chain_lines = (
        [_format_redacted_line(ln, max_display_len=200) for ln in _split_lines_strict(chain_res.stdout) if ln.strip()][:limit]
        if chain_res.returncode == 0 and limit > 0
        else []
    )
    return (
        {
            "command": "boot", "ok": True, "systemd": {"available": True, "state": "running"},
            "boot_time": time_lines, "blame": blame_items, "critical_chain": chain_lines, "warnings": warnings,
        },
        0,
    )


def do_summary(args: argparse.Namespace) -> Tuple[Dict[str, Any], int]:
    status_data, status_rc = do_status(args)
    failed_data, failed_rc = do_failed(args)
    timers_data, timers_rc = do_timers(args)
    boot_data, boot_rc = do_boot(args)

    warnings: List[str] = []
    for section in (status_data, failed_data, timers_data, boot_data):
        for w in section.get("warnings", []):
            if w not in warnings:
                warnings.append(w)

    systemd_available = bool(status_data.get("systemd", {}).get("available"))
    overall_ok = True if not systemd_available else (status_rc == 0 and failed_rc == 0 and timers_rc == 0 and boot_rc == 0)
    return (
        {
            "command": "summary", "ok": overall_ok, "systemd": status_data.get("systemd", {}),
            "status": status_data,
            "failed": {"failed_count": failed_data.get("failed_count", 0), "units": failed_data.get("units", [])},
            "timers": {"timer_count": timers_data.get("timer_count", 0), "unscheduled_count": timers_data.get("unscheduled_count", 0)},
            "boot": {"boot_time": boot_data.get("boot_time"), "top_blame_count": len(boot_data.get("blame", []))},
            "warnings": warnings,
        },
        0 if overall_ok else 1,
    )


def format_human(data: Dict[str, Any]) -> str:
    """Render concise, human-readable output (never a raw JSON dump)."""
    cmd = data.get("command", "unknown")
    lines: List[str] = [f"systemd-admin {cmd}: {'OK' if data.get('ok') else 'FAIL'}"]
    if data.get("error"):
        lines.append(f"  error: {data['error']}")

    systemd_info = data.get("systemd")
    if isinstance(systemd_info, dict) and systemd_info:
        ver = f" ({systemd_info['version']})" if systemd_info.get("version") else ""
        lines.append(f"  systemd: available={systemd_info.get('available')} state={systemd_info.get('state', 'unknown')}{ver}")
        if systemd_info.get("reason"):
            lines.append(f"  reason: {systemd_info['reason']}")

    if cmd == "status" and isinstance(data.get("unit"), dict):
        u = data["unit"]
        lines.append(f"  unit: {u.get('name')} state={u.get('state')} load={u.get('load_state', 'n/a')} sub={u.get('sub_state', 'n/a')}")
        if u.get("available"):
            cg = u.get("cgroup") or {}
            lines.append(f"  runtime: pid={u.get('main_pid')} restarts={u.get('n_restarts')} result={u.get('result') or 'n/a'} exit={u.get('exec_main_status') or 'n/a'}")
            lines.append(f"  cgroup: mem_current={cg.get('memory_current_bytes')} mem_max={cg.get('memory_max_bytes')} oom_policy={cg.get('oom_policy') or 'n/a'}")
            if u.get("fragment_path"):
                lines.append(f"  fragment: {u['fragment_path']}")
    elif cmd == "failed":
        lines.append(f"  failed_count: {data.get('failed_count', 0)}")
        for item in data.get("units", []):
            tags = [t for t in (f"result={item['result']}" if item.get("result") else "", f"restarts={item['n_restarts']}" if item.get("n_restarts") is not None else "", "OOM" if item.get("oom_killed") else "") if t]
            lines.append(f"  - {item.get('unit')}: {item.get('active')}/{item.get('sub')}" + (f" ({', '.join(tags)})" if tags else ""))
    elif cmd == "timers":
        lines.append(f"  timers: total={data.get('timer_count', 0)} unscheduled={data.get('unscheduled_count', 0)}")
        for item in data.get("timers", []):
            lines.append(f"  - {item.get('unit')} -> {item.get('activates')} [{'scheduled' if item.get('scheduled') else 'unscheduled'}]")
    elif cmd == "journal":
        sig = data.get("signals") or {}
        lines.append(f"  source={data.get('source')} lines={data.get('line_count', 0)} errors={sig.get('error_like_lines', 0)} oom={sig.get('oom_signals', 0)} restart_signals={sig.get('restart_limit_signals', 0)}")
        lines.extend(f"  | {entry_line}" for entry_line in data.get("lines", []))
    elif cmd == "unit-check":
        verify = data.get("systemd_analyze_verify") or {}
        lines.append(f"  file: {data.get('file', 'n/a')} errors={data.get('error_count', 0)} warnings={data.get('warning_count', 0)}")
        lines.append(f"  systemd-analyze verify: {verify.get('state', 'n/a')}")
        for f in data.get("findings", []):
            lines.append(f"  - [{f.get('severity', '').upper()}] L{f.get('line', 1)} {f.get('code')}: {f.get('message')}")
        lines.extend(f"  | {out_line}" for out_line in verify.get("output", []))
    elif cmd == "boot":
        lines.extend(f"  boot_time: {bt}" for bt in (data.get("boot_time") or []))
        lines.extend(f"  - {item.get('duration'):>10}  {item.get('unit')}" for item in data.get("blame", []))
    elif cmd == "summary":
        failed, timers, boot = data.get("failed") or {}, data.get("timers") or {}, data.get("boot") or {}
        lines.append(f"  failed_units: {failed.get('failed_count', 0)}")
        lines.append(f"  timers: {timers.get('timer_count', 0)} (unscheduled={timers.get('unscheduled_count', 0)})")
        if boot.get("boot_time"):
            lines.append(f"  boot_time: {boot['boot_time'][0]}")

    lines.extend(f"  warning: {w}" for w in data.get("warnings", []))
    return "\n".join(lines)


def _make_common_parser(*, with_defaults: bool) -> argparse.ArgumentParser:
    """Create shared flags parser (SUPPRESS on subparsers to preserve root flags)."""
    parser = argparse.ArgumentParser(add_help=False)

    def _kw(default_val: Any) -> Dict[str, Any]:
        return {"default": default_val} if with_defaults else {"default": argparse.SUPPRESS}

    parser.add_argument("--json", action="store_true", help="Emit JSON output", **_kw(False))
    parser.add_argument("--unit", help="Target systemd unit name", **_kw(None))
    parser.add_argument("--since", help="Lower time bound for journalctl", **_kw(None))
    parser.add_argument("--file", help="Unit file path for unit-check", **_kw(None))
    parser.add_argument("--log-file", dest="log_file", help="Offline journal file path", **_kw(None))
    parser.add_argument("--lines", type=int, help="Maximum journal lines", **_kw(DEFAULT_LINES))
    parser.add_argument("--limit", type=int, help="Maximum listing items", **_kw(DEFAULT_LIMIT))
    parser.add_argument("--priority", help="Syslog priority filter", **_kw(None))
    parser.add_argument("--timeout", type=int, help="Subprocess timeout in seconds (1-300)", **_kw(DEFAULT_TIMEOUT))
    parser.add_argument("--user", action="store_true", help="Query user manager", **_kw(False))
    parser.add_argument("--offline", action="store_true", help="Skip live systemd-analyze verify", **_kw(False))
    parser.add_argument("--systemctl-bin", dest="systemctl_bin", help="Override systemctl binary", **_kw("systemctl"))
    parser.add_argument("--journalctl-bin", dest="journalctl_bin", help="Override journalctl binary", **_kw("journalctl"))
    parser.add_argument("--systemd-analyze-bin", dest="systemd_analyze_bin", help="Override systemd-analyze binary", **_kw("systemd-analyze"))
    return parser


def build_parser() -> argparse.ArgumentParser:
    root_common = _make_common_parser(with_defaults=True)
    sub_common = _make_common_parser(with_defaults=False)
    parser = argparse.ArgumentParser(
        prog="systemd_diagnose.py",
        description="Read-only systemd diagnostics and offline unit safety checker.",
        parents=[root_common],
    )
    sub = parser.add_subparsers(dest="command")
    for name, help_text in (
        ("status", "Inspect host or single-unit systemd health"),
        ("failed", "List failed units with restart-loop and OOM signals"),
        ("timers", "Audit scheduled and unscheduled systemd timers"),
        ("journal", "Bounded journalctl or offline log file triage"),
        ("unit-check", "Static and systemd-analyze unit verification"),
        ("boot", "Boot timing, blame, and critical-chain summary"),
        ("summary", "Aggregated read-only host diagnostic summary"),
    ):
        sub.add_parser(name, parents=[sub_common], help=help_text)
    return parser


def _validate_binary_overrides(args: argparse.Namespace) -> None:
    args.systemctl_bin = _validate_arg(args.systemctl_bin, "--systemctl-bin", allow_spaces=True)
    args.journalctl_bin = _validate_arg(args.journalctl_bin, "--journalctl-bin", allow_spaces=True)
    args.systemd_analyze_bin = _validate_arg(args.systemd_analyze_bin, "--systemd-analyze-bin", allow_spaces=True)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    command = args.command or "summary"
    handlers = {
        "status": do_status, "failed": do_failed, "timers": do_timers,
        "journal": do_journal, "unit-check": do_unit_check, "boot": do_boot, "summary": do_summary,
    }
    try:
        _validate_binary_overrides(args)
        _validate_timeout(args.timeout)
        data, exit_code = handlers[command](args)
    except ValidationError as exc:
        msg = redact_secrets(str(exc))
        if getattr(args, "json", False):
            sys.stdout.write(json.dumps({"command": command, "ok": False, "error": msg}, indent=2, sort_keys=True) + "\n")
        else:
            sys.stderr.write(f"validation error: {msg}\n")
        return 2

    sys.stdout.write((json.dumps(data, indent=2, sort_keys=True) if args.json else format_human(data)) + "\n")
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
