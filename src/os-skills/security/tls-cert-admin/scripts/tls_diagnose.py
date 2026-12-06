#!/usr/bin/env python3
"""Read-only X.509/TLS certificate diagnostics and renewal preflight helper (Python 3.8+ stdlib).

Security guarantees:
- Zero shell=True subprocesses; every external command uses an explicit argv list,
  LC_ALL=C environment, bounded timeout, and non-interactive stdin.
- Zero private key or secret disclosure: private key PEM blocks, passphrases,
  ACME account keys, and DNS API tokens are never printed, logged, or embedded
  in human or JSON output.
- Strict input validation: rejects option injection (leading '-'), path
  traversal ('..'), control characters, symlinked scan roots, and malformed
  host/port/SNI inputs.
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import hmac
import ipaddress
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

MAX_FILE_BYTES = 4 * 1024 * 1024  # 4 MiB cap for cert/key/config files
MAX_CMD_OUTPUT_BYTES = 4 * 1024 * 1024
CHUNK_BYTES = 64 * 1024
DEFAULT_TIMEOUT = 10
MIN_TIMEOUT = 1
MAX_TIMEOUT = 300
DEFAULT_WARN_DAYS = 30
DEFAULT_CRIT_DAYS = 7
DEFAULT_MAX_FILES = 200
MAX_SCAN_FILES = 2000
MAX_SCAN_DEPTH = 16
MAX_REDACT_LEN = 65536

CERT_EXTENSIONS = frozenset({".pem", ".crt", ".cer", ".der"})
KEY_EXTENSIONS = frozenset({".key"})

DEPRECATED_PROTOCOLS = frozenset({
    "sslv2",
    "sslv3",
    "tlsv1",
    "tlsv1.0",
    "tlsv1.1",
})

WEAK_CIPHER_TOKENS = (
    "null",
    "exp",
    "export",
    "rc4",
    "rc2",
    "des",
    "3des",
    "md5",
    "anull",
    "enull",
    "adh",
    "aecdh",
    "idea",
    "seed",
)

WEAK_SIG_SUBSTRINGS = ("md2", "md4", "md5", "sha1", "sha-1")

_PEM_CERT_BLOCK_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----[\r\n]+[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----"
)
_PEM_PUBKEY_BLOCK_RE = re.compile(
    r"-----BEGIN PUBLIC KEY-----[\r\n]+([A-Za-z0-9+/=\r\n]+)-----END PUBLIC KEY-----"
)
_PRIVATE_KEY_HEADER_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]{0,40} )?PRIVATE KEY-----"
)
_ENCRYPTED_KEY_HEADER_RE = re.compile(
    r"(?:-----BEGIN ENCRYPTED PRIVATE KEY-----|Proc-Type:\s*4,\s*ENCRYPTED)",
    re.IGNORECASE,
)

# Linear-time redaction regexes (no nested quantifiers).
_PEM_PRIV_BLOCK_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]{0,40} )?PRIVATE KEY-----.*?-----END (?:[A-Z0-9 ]{0,40} )?PRIVATE KEY-----",
    re.DOTALL,
)
_PGP_PRIV_BLOCK_RE = re.compile(
    r"-----BEGIN PGP PRIVATE KEY BLOCK-----.*?-----END PGP PRIVATE KEY BLOCK-----",
    re.DOTALL,
)
_PEM_PRIV_UNCLOSED_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]{0,40} )?PRIVATE KEY-----[\s\S]*"
)
_PGP_PRIV_UNCLOSED_RE = re.compile(
    r"-----BEGIN PGP PRIVATE KEY BLOCK-----[\s\S]*"
)
_HEX_KEYID_RE = re.compile(r"^[0-9A-F]{2}(?::[0-9A-F]{2})+$")
_ENGLISH_MONTHS = {
    "jan": 1,
    "feb": 2,
    "mar": 3,
    "apr": 4,
    "may": 5,
    "jun": 6,
    "jul": 7,
    "aug": 8,
    "sep": 9,
    "oct": 10,
    "nov": 11,
    "dec": 12,
}
_OPENSSL_DATE_RE = re.compile(
    r"^([A-Za-z]{3})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+(\d{4})(?:\s+[A-Za-z0-9_+-]+)?$"
)
_ISO_DATE_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\s*Z|\s+GMT|\s+UTC)?$"
)
_AUTH_HEADER_RE = re.compile(
    r"(?i)(\bAuthorization\s*:\s*(?:Bearer|Basic|Token|Digest)\s+)([^\r\n]+)"
)
_URI_CRED_RE = re.compile(
    r"([A-Za-z][A-Za-z0-9+.-]{1,20}://[^/\s:@\"']{1,128}:)([^/\s@\"']{1,512})(@)"
)
_SECRET_KV_RE = re.compile(
    r"(?i)\b("
    r"password|passwd|passphrase|pwd|secret|token|api[_-]?key|access[_-]?key|"
    r"secret[_-]?key|private[_-]?key|client[_-]?secret|auth[_-]?token|"
    r"cf_token|cf_key|cf_email_key|ali_key|ali_secret|aws_secret_access_key|"
    r"aws_access_key_id|dns_[a-z0-9_]{1,32}(?:token|key|secret|password)|"
    r"account[_-]?key"
    r")(\s*[:=]\s*)([^\s,;\"']+|\"[^\"]{0,512}\"|'[^']{0,512}')"
)
_JWK_PRIV_RE = re.compile(
    r'("(?:d|p|q|dp|dq|qi|k)"\s*:\s*")([^"]{1,2048})(")'
)

_DNS_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_SERVICE_NAME_RE = re.compile(r"^[A-Za-z0-9@._:-]{1,128}$")

_SEVERITY_ORDER = {"OK": 0, "INFO": 1, "WARN": 2, "CRITICAL": 3, "ERROR": 4}


class ValidationError(ValueError):
    """Raised when CLI arguments fail strict security or format validation."""


class FileLimitError(ValueError):
    """Raised when a file is unreadable, non-regular, or exceeds size limits."""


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
        error: str = "",
    ) -> None:
        self.argv = argv
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr
        self.missing = missing
        self.timed_out = timed_out
        self.error = error


def _utc_now(now: Optional[dt.datetime] = None) -> dt.datetime:
    if now is not None:
        if now.tzinfo is None:
            return now.replace(tzinfo=dt.timezone.utc)
        return now.astimezone(dt.timezone.utc)
    return dt.datetime.now(dt.timezone.utc)


def redact_sensitive_text(text: str) -> str:
    """Redact private key blocks, passphrases, ACME/DNS tokens, and JWK secrets in linear time."""
    if not text:
        return text
    # Redact closed AND unclosed/truncated private key blocks BEFORE length truncation
    # so key payloads straddling MAX_REDACT_LEN can never leak.
    text = _PEM_PRIV_BLOCK_RE.sub("[REDACTED_PRIVATE_KEY]", text)
    text = _PGP_PRIV_BLOCK_RE.sub("[REDACTED_PRIVATE_KEY]", text)
    text = _PEM_PRIV_UNCLOSED_RE.sub("[REDACTED_PRIVATE_KEY]", text)
    text = _PGP_PRIV_UNCLOSED_RE.sub("[REDACTED_PRIVATE_KEY]", text)
    text = _PRIVATE_KEY_HEADER_RE.sub("[REDACTED_PRIVATE_KEY]", text)
    if len(text) > MAX_REDACT_LEN:
        text = text[:MAX_REDACT_LEN] + "...[truncated]"
    text = _AUTH_HEADER_RE.sub(r"\1[REDACTED]", text)
    text = _URI_CRED_RE.sub(r"\1[REDACTED]\3", text)
    text = _SECRET_KV_RE.sub(r"\1\2[REDACTED]", text)
    text = _JWK_PRIV_RE.sub(r"\1[REDACTED]\3", text)
    return text


def sanitize_payload(obj: Any) -> Any:
    """Recursively sanitize every string in a payload so secrets can never leak."""
    if isinstance(obj, str):
        return redact_sensitive_text(obj)
    if isinstance(obj, list):
        return [sanitize_payload(item) for item in obj]
    if isinstance(obj, dict):
        return {str(k): sanitize_payload(v) for k, v in obj.items()}
    return obj


def _has_control_chars(value: str) -> bool:
    for ch in value:
        code = ord(ch)
        if code < 32 or code == 127:
            return True
    return False


def _validate_non_option(value: str, flag_name: str, *, max_len: int = 1024) -> str:
    if not isinstance(value, str) or not value or not value.strip():
        raise ValidationError(f"{flag_name} must be a non-empty string")
    if len(value) > max_len:
        raise ValidationError(f"{flag_name} exceeds maximum length ({max_len})")
    if _has_control_chars(value):
        raise ValidationError(f"{flag_name} contains forbidden control characters")
    if value.startswith("-"):
        raise ValidationError(
            f"{flag_name} must not start with '-' (option injection / stdin dash rejected)"
        )
    return value


def _validate_path(
    raw_path: str,
    flag_name: str,
    *,
    must_exist: bool = True,
    expect_dir: bool = False,
    reject_symlink: bool = False,
) -> Path:
    cleaned = _validate_non_option(raw_path, flag_name, max_len=2048)
    path = Path(cleaned)
    if ".." in path.parts:
        raise ValidationError(f"{flag_name} must not contain '..' path traversal segments")
    if reject_symlink and os.path.islink(cleaned):
        raise ValidationError(f"{flag_name} rejects symlinked path: {cleaned}")
    if must_exist:
        if not os.path.exists(cleaned):
            raise ValidationError(f"{flag_name} path does not exist: {cleaned}")
        try:
            st = os.stat(cleaned)
        except OSError as exc:
            raise ValidationError(f"{flag_name} cannot be stated: {exc}")
        if expect_dir:
            if not stat.S_ISDIR(st.st_mode):
                raise ValidationError(f"{flag_name} must be a directory: {cleaned}")
        else:
            if not stat.S_ISREG(st.st_mode):
                raise ValidationError(f"{flag_name} must be a regular file: {cleaned}")
    return path


def _validate_bin(raw_bin: str, flag_name: str) -> str:
    cleaned = _validate_non_option(raw_bin, flag_name, max_len=1024)
    if "/" in cleaned or os.sep in cleaned:
        if ".." in Path(cleaned).parts:
            raise ValidationError(f"{flag_name} must not contain '..' path traversal segments")
    else:
        if any(ch.isspace() for ch in cleaned):
            raise ValidationError(f"{flag_name} command name must not contain whitespace")
    return cleaned


def _is_valid_dns_hostname(value: str) -> bool:
    host = value[:-1] if value.endswith(".") else value
    if not host or len(host) > 253:
        return False
    labels = host.split(".")
    for label in labels:
        if not _DNS_LABEL_RE.match(label):
            return False
    return True


def _validate_host(raw_host: str, flag_name: str = "--host") -> Tuple[str, bool]:
    """Validate host as either an IP literal or RFC 1123 hostname. Returns (host, is_ip)."""
    cleaned = _validate_non_option(raw_host, flag_name, max_len=255)
    if any(ch.isspace() for ch in cleaned):
        raise ValidationError(f"{flag_name} must not contain whitespace")
    # Strip optional IPv6 brackets for validation.
    unbracketed = cleaned
    if cleaned.startswith("[") and cleaned.endswith("]"):
        unbracketed = cleaned[1:-1]
    try:
        ip_obj = ipaddress.ip_address(unbracketed)
        return str(ip_obj), True
    except ValueError:
        pass
    if ":" in cleaned:
        raise ValidationError(
            f"{flag_name} must be a hostname or IP without a port suffix (use --port)"
        )
    if not _is_valid_dns_hostname(cleaned):
        raise ValidationError(f"{flag_name} is not a valid hostname or IP address: {cleaned}")
    return cleaned, False


def _validate_sni(raw_sni: str, flag_name: str = "--sni") -> str:
    cleaned = _validate_non_option(raw_sni, flag_name, max_len=255)
    if any(ch.isspace() for ch in cleaned):
        raise ValidationError(f"{flag_name} must not contain whitespace")
    is_ip = False
    try:
        ipaddress.ip_address(cleaned)
        is_ip = True
    except ValueError:
        is_ip = False
    if is_ip:
        raise ValidationError(f"{flag_name} must be a DNS hostname, not an IP address (RFC 6066)")
    if not _is_valid_dns_hostname(cleaned):
        raise ValidationError(f"{flag_name} is not a valid DNS hostname: {cleaned}")
    return cleaned


def _validate_hostname_filter(raw_hostname: str, flag_name: str = "--hostname") -> str:
    host, _ = _validate_host(raw_hostname, flag_name)
    return host


def _validate_port(port: int) -> int:
    if not isinstance(port, int) or port < 1 or port > 65535:
        raise ValidationError("--port must be an integer between 1 and 65535")
    return port


def _validate_timeout(timeout: int) -> int:
    if not isinstance(timeout, int) or timeout < MIN_TIMEOUT or timeout > MAX_TIMEOUT:
        raise ValidationError(f"--timeout must be between {MIN_TIMEOUT} and {MAX_TIMEOUT}")
    return timeout


def _validate_days(warn_days: int, crit_days: int) -> Tuple[int, int]:
    if not isinstance(warn_days, int) or warn_days < 0 or warn_days > 36500:
        raise ValidationError("--warn-days must be between 0 and 36500")
    if not isinstance(crit_days, int) or crit_days < 0 or crit_days > 36500:
        raise ValidationError("--crit-days must be between 0 and 36500")
    if crit_days > warn_days:
        raise ValidationError("--crit-days must be less than or equal to --warn-days")
    return warn_days, crit_days


def _validate_max_files(max_files: int) -> int:
    if not isinstance(max_files, int) or max_files < 1 or max_files > MAX_SCAN_FILES:
        raise ValidationError(f"--max-files must be between 1 and {MAX_SCAN_FILES}")
    return max_files


def _run_cmd(
    argv: List[str],
    *,
    timeout: int = DEFAULT_TIMEOUT,
    input_bytes: Optional[bytes] = None,
    input_text: Optional[str] = None,
) -> CmdResult:
    """Run an external binary with shell=False, LC_ALL=C, bounded timeout, and non-interactive stdin."""
    env = os.environ.copy()
    env["LC_ALL"] = "C"
    env["LANG"] = "C"

    kwargs: Dict[str, Any] = {
        "shell": False,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "env": env,
        "timeout": timeout,
    }
    if input_bytes is not None:
        kwargs["input"] = input_bytes
    elif input_text is not None:
        kwargs["input"] = input_text.encode("utf-8", errors="replace")
    else:
        kwargs["stdin"] = subprocess.DEVNULL

    try:
        proc = subprocess.run(argv, **kwargs)
    except FileNotFoundError:
        return CmdResult(argv, 127, missing=True, error=f"binary not found: {argv[0]}")
    except PermissionError as exc:
        return CmdResult(argv, 126, error=f"permission denied executing {argv[0]}: {exc}")
    except subprocess.TimeoutExpired:
        return CmdResult(argv, 124, timed_out=True, error=f"command timed out after {timeout}s")
    except OSError as exc:
        return CmdResult(argv, 1, error=f"failed executing {argv[0]}: {exc}")

    raw_out = proc.stdout or b""
    raw_err = proc.stderr or b""
    if len(raw_out) > MAX_CMD_OUTPUT_BYTES:
        raw_out = raw_out[:MAX_CMD_OUTPUT_BYTES]
    if len(raw_err) > MAX_CMD_OUTPUT_BYTES:
        raw_err = raw_err[:MAX_CMD_OUTPUT_BYTES]

    return CmdResult(
        argv,
        proc.returncode,
        stdout=raw_out.decode("utf-8", errors="replace"),
        stderr=raw_err.decode("utf-8", errors="replace"),
    )


def _read_file_bounded(
    path: Path, max_bytes: int = MAX_FILE_BYTES, *, nofollow: bool = False
) -> bytes:
    """Safely read a regular file with O_NONBLOCK, optional O_NOFOLLOW, and a strict byte cap."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
    if nofollow:
        flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        raise FileLimitError(f"cannot open {path}: {exc}")
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise FileLimitError(f"not a regular file: {path}")
        if st.st_size > max_bytes:
            raise FileLimitError(f"file exceeds {max_bytes} byte safety limit: {path}")
        chunks: List[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise FileLimitError(f"file exceeds {max_bytes} byte safety limit: {path}")
            chunks.append(chunk)
        return b"".join(chunks)
    except OSError as exc:
        raise FileLimitError(f"cannot read {path}: {exc}")
    finally:
        os.close(fd)


def _stat_permissions(path: Path, *, nofollow: bool = False) -> Dict[str, Any]:
    """Return file permission metadata without reading file contents."""
    if nofollow:
        st = os.lstat(str(path))
        if stat.S_ISLNK(st.st_mode):
            raise FileLimitError(f"symlink rejected: {path}")
        if not stat.S_ISREG(st.st_mode):
            raise FileLimitError(f"not a regular file: {path}")
        is_symlink = False
    else:
        is_symlink = os.path.islink(str(path))
        st = os.stat(str(path))
    mode = stat.S_IMODE(st.st_mode)
    group_bits = mode & 0o070
    world_bits = mode & 0o007
    return {
        "mode_octal": f"{mode:04o}",
        "mode_int": mode,
        "uid": st.st_uid,
        "gid": st.st_gid,
        "is_symlink": is_symlink,
        "group_accessible": bool(group_bits),
        "world_accessible": bool(world_bits),
        "owner_only": (mode & 0o077) == 0,
    }


def _extract_pem_certificates(raw_bytes: bytes) -> Tuple[List[str], bool, bool]:
    """Extract only CERTIFICATE PEM blocks and detect presence of private keys/encryption.

    Returns (cert_pem_blocks, has_private_key, has_encrypted_key).
    Private key contents are never returned.
    """
    text = raw_bytes.decode("latin-1", errors="replace")
    certs = _PEM_CERT_BLOCK_RE.findall(text)
    has_priv = bool(_PRIVATE_KEY_HEADER_RE.search(text))
    has_enc = bool(_ENCRYPTED_KEY_HEADER_RE.search(text))
    return certs, has_priv, has_enc


def _parse_openssl_date(raw: str) -> Optional[dt.datetime]:
    """Parse OpenSSL GMT date strings like 'Dec  6 08:58:02 2026 GMT' without locale dependency."""
    cleaned = " ".join(raw.strip().split())
    m_ossl = _OPENSSL_DATE_RE.match(cleaned)
    if m_ossl:
        month = _ENGLISH_MONTHS.get(m_ossl.group(1).lower())
        if month is None:
            return None
        try:
            return dt.datetime(
                int(m_ossl.group(6)),
                month,
                int(m_ossl.group(2)),
                int(m_ossl.group(3)),
                int(m_ossl.group(4)),
                int(m_ossl.group(5)),
                tzinfo=dt.timezone.utc,
            )
        except ValueError:
            return None

    m_iso = _ISO_DATE_RE.match(cleaned)
    if m_iso:
        try:
            return dt.datetime(
                int(m_iso.group(1)),
                int(m_iso.group(2)),
                int(m_iso.group(3)),
                int(m_iso.group(4)),
                int(m_iso.group(5)),
                int(m_iso.group(6)),
                tzinfo=dt.timezone.utc,
            )
        except ValueError:
            return None
    return None


def _parse_sans(x509_text: str) -> Dict[str, List[str]]:
    """Extract DNS, IP, URI, and email SANs from `openssl x509 -text` output."""
    sans: Dict[str, List[str]] = {"dns": [], "ip": [], "uri": [], "email": []}
    lines = x509_text.splitlines()
    in_san = False
    san_indent = -1
    raw_entries: List[str] = []

    for line in lines:
        stripped = line.strip()
        if not in_san:
            if stripped.startswith("X509v3 Subject Alternative Name:"):
                in_san = True
                san_indent = len(line) - len(line.lstrip())
                continue
        else:
            if not stripped:
                break
            indent = len(line) - len(line.lstrip())
            if indent <= san_indent:
                break
            # Stop if another X509v3 extension or top-level section begins.
            if stripped.startswith("X509v3 ") or stripped.startswith("Signature Algorithm:"):
                break
            raw_entries.append(stripped)

    combined = ", ".join(raw_entries)
    for token in combined.split(","):
        item = token.strip()
        if not item:
            continue
        low = item.lower()
        if low.startswith("dns:"):
            val = item[4:].strip()
            if val:
                sans["dns"].append(val)
        elif low.startswith("ip address:"):
            val = item[11:].strip()
            if val:
                sans["ip"].append(val)
        elif low.startswith("ip:"):
            val = item[3:].strip()
            if val:
                sans["ip"].append(val)
        elif low.startswith("uri:"):
            val = item[4:].strip()
            if val:
                sans["uri"].append(val)
        elif low.startswith("email:"):
            val = item[6:].strip()
            if val:
                sans["email"].append(val)
    return sans


def match_hostname_against_sans(hostname: str, sans: Dict[str, List[str]]) -> Dict[str, Any]:
    """Perform RFC 6125 / RFC 2818 hostname or IP matching against SAN entries."""
    candidate = hostname.strip()
    is_ip = False
    norm_ip: Optional[str] = None
    try:
        norm_ip = str(ipaddress.ip_address(candidate))
        is_ip = True
    except ValueError:
        pass

    if is_ip:
        for ip_entry in sans.get("ip", []):
            try:
                if str(ipaddress.ip_address(ip_entry.strip())) == norm_ip:
                    return {"hostname": candidate, "matched": True, "matched_san": f"IP:{ip_entry}"}
            except ValueError:
                continue
        return {"hostname": candidate, "matched": False, "matched_san": None}

    target = candidate.lower()
    if target.endswith("."):
        target = target[:-1]
    target_labels = target.split(".")

    for dns_entry in sans.get("dns", []):
        pattern = dns_entry.strip().lower()
        if pattern.endswith("."):
            pattern = pattern[:-1]
        if not pattern:
            continue
        if pattern == target:
            return {"hostname": candidate, "matched": True, "matched_san": f"DNS:{dns_entry}"}
        # RFC 6125 single-label leftmost wildcard: *.example.com (at least 3 labels).
        if pattern.startswith("*."):
            pat_labels = pattern.split(".")
            if (
                len(pat_labels) >= 3
                and pat_labels[0] == "*"
                and all("*" not in lbl for lbl in pat_labels[1:])
                and len(target_labels) == len(pat_labels)
                and target_labels[1:] == pat_labels[1:]
                and bool(target_labels[0])
            ):
                return {"hostname": candidate, "matched": True, "matched_san": f"DNS:{dns_entry}"}
    return {"hostname": candidate, "matched": False, "matched_san": None}


def _parse_x509_output(text: str) -> Dict[str, Any]:
    """Parse combined `openssl x509 -noout -text -certopt no_sigdump -dates -subject -issuer -serial -fingerprint -sha256` output."""
    subject = ""
    issuer = ""
    serial = ""
    sha256_fp = ""
    not_before_raw = ""
    not_after_raw = ""
    sig_alg = ""
    pubkey_alg = ""
    pubkey_bits: Optional[int] = None
    ec_curve = ""
    is_ca = False
    ski = ""
    aki = ""

    lines = text.splitlines()
    for idx, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith("subject=") and not subject:
            subject = stripped[len("subject="):].strip()
        elif stripped.startswith("issuer=") and not issuer:
            issuer = stripped[len("issuer="):].strip()
        elif stripped.startswith("serial=") and not serial:
            serial = stripped[len("serial="):].strip()
        elif stripped.startswith("notBefore=") and not not_before_raw:
            not_before_raw = stripped[len("notBefore="):].strip()
        elif stripped.startswith("notAfter=") and not not_after_raw:
            not_after_raw = stripped[len("notAfter="):].strip()
        else:
            fp_match = re.match(r"(?i)^sha256\s+fingerprint=(.+)$", stripped)
            if fp_match and not sha256_fp:
                sha256_fp = fp_match.group(1).strip().upper()
                continue

        if stripped.startswith("Signature Algorithm:") and not sig_alg:
            sig_alg = stripped.split(":", 1)[1].strip()
        elif stripped.startswith("Public Key Algorithm:") and not pubkey_alg:
            pubkey_alg = stripped.split(":", 1)[1].strip()
        elif "Public-Key:" in stripped and pubkey_bits is None:
            m_bits = re.search(r"Public-Key:\s*\((\d+)\s*bit", stripped)
            if m_bits:
                pubkey_bits = int(m_bits.group(1))
        elif stripped.startswith("NIST CURVE:") and not ec_curve:
            ec_curve = stripped.split(":", 1)[1].strip()
        elif stripped.startswith("ASN1 OID:") and not ec_curve:
            ec_curve = stripped.split(":", 1)[1].strip()
        elif stripped.startswith("X509v3 Basic Constraints:"):
            if idx + 1 < len(lines) and "CA:TRUE" in lines[idx + 1].upper():
                is_ca = True
        elif stripped.startswith("X509v3 Subject Key Identifier:"):
            if idx + 1 < len(lines):
                cand_ski = lines[idx + 1].strip().upper()
                if _HEX_KEYID_RE.match(cand_ski):
                    ski = cand_ski
        elif stripped.startswith("X509v3 Authority Key Identifier:"):
            aki_indent = len(line) - len(line.lstrip())
            scan_idx = idx + 1
            while scan_idx < len(lines):
                sub_line = lines[scan_idx]
                sub_stripped = sub_line.strip()
                if not sub_stripped:
                    break
                sub_indent = len(sub_line) - len(sub_line.lstrip())
                if sub_indent <= aki_indent:
                    break
                if sub_stripped.lower().startswith("keyid:"):
                    cand_aki = sub_stripped[6:].strip().upper()
                    if _HEX_KEYID_RE.match(cand_aki):
                        aki = cand_aki
                        break
                elif _HEX_KEYID_RE.match(sub_stripped.upper()):
                    aki = sub_stripped.upper()
                    break
                scan_idx += 1

    # Fallback subject/issuer/dates from -text body if footer lines absent.
    if not subject:
        m = re.search(r"^\s+Subject:\s*(.+)$", text, re.MULTILINE)
        if m:
            subject = m.group(1).strip()
    if not issuer:
        m = re.search(r"^\s+Issuer:\s*(.+)$", text, re.MULTILINE)
        if m:
            issuer = m.group(1).strip()
    if not not_before_raw:
        m = re.search(r"^\s+Not Before:\s*(.+)$", text, re.MULTILINE)
        if m:
            not_before_raw = m.group(1).strip()
    if not not_after_raw:
        m = re.search(r"^\s+Not After\s*:\s*(.+)$", text, re.MULTILINE)
        if m:
            not_after_raw = m.group(1).strip()

    # Normalize key algorithm label and implicit key sizes for EdDSA.
    alg_low = pubkey_alg.lower()
    if "rsa" in alg_low:
        key_type = "RSA"
    elif "ecpublickey" in alg_low or "ecdsa" in alg_low:
        key_type = "EC"
    elif "ed25519" in alg_low:
        key_type = "Ed25519"
        if pubkey_bits is None:
            pubkey_bits = 256
    elif "ed448" in alg_low:
        key_type = "Ed448"
        if pubkey_bits is None:
            pubkey_bits = 448
    elif "dsa" in alg_low:
        key_type = "DSA"
    else:
        key_type = pubkey_alg or "UNKNOWN"

    sans = _parse_sans(text)
    not_before_dt = _parse_openssl_date(not_before_raw) if not_before_raw else None
    not_after_dt = _parse_openssl_date(not_after_raw) if not_after_raw else None

    self_signed = bool(subject and issuer and subject == issuer)
    if ski and aki and ski != aki:
        self_signed = False

    return {
        "subject": subject,
        "issuer": issuer,
        "serial": serial,
        "sha256_fingerprint": sha256_fp,
        "not_before": not_before_dt.strftime("%Y-%m-%dT%H:%M:%SZ") if not_before_dt else not_before_raw,
        "not_after": not_after_dt.strftime("%Y-%m-%dT%H:%M:%SZ") if not_after_dt else not_after_raw,
        "_not_before_dt": not_before_dt,
        "_not_after_dt": not_after_dt,
        "signature_algorithm": sig_alg,
        "public_key_algorithm": key_type,
        "public_key_algorithm_raw": pubkey_alg,
        "public_key_bits": pubkey_bits,
        "ec_curve": ec_curve or None,
        "is_ca": is_ca,
        "self_signed": self_signed,
        "sans": sans,
    }


def _evaluate_cert_findings(
    parsed: Dict[str, Any],
    *,
    now: dt.datetime,
    warn_days: int,
    crit_days: int,
    hostname: Optional[str] = None,
    context_label: str = "certificate",
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """Evaluate validity (notBefore & notAfter), weak crypto, SANs, and hostname match."""
    findings: List[Dict[str, Any]] = []
    nb_dt: Optional[dt.datetime] = parsed.pop("_not_before_dt", None)
    na_dt: Optional[dt.datetime] = parsed.pop("_not_after_dt", None)

    not_yet_valid = False
    expired = False
    days_remaining: Optional[float] = None
    starts_in_seconds: Optional[int] = None

    if nb_dt is not None:
        if now < nb_dt:
            not_yet_valid = True
            starts_in_seconds = int((nb_dt - now).total_seconds())
            findings.append({
                "severity": "CRITICAL",
                "code": "CERT_NOT_YET_VALID",
                "message": (
                    f"{context_label} is not yet valid (notBefore={parsed['not_before']}, "
                    f"starts in {starts_in_seconds}s; check clock/NTP skew)"
                ),
            })
    else:
        findings.append({
            "severity": "WARN",
            "code": "UNPARSEABLE_NOT_BEFORE",
            "message": f"{context_label} notBefore timestamp could not be parsed",
        })

    if na_dt is not None:
        delta = na_dt - now
        days_remaining = round(delta.total_seconds() / 86400.0, 2)
        if now >= na_dt:
            expired = True
            findings.append({
                "severity": "CRITICAL",
                "code": "CERT_EXPIRED",
                "message": f"{context_label} has expired (notAfter={parsed['not_after']}, {abs(days_remaining):.2f}d ago)",
            })
        elif days_remaining <= crit_days:
            findings.append({
                "severity": "CRITICAL",
                "code": "CERT_EXPIRING_CRITICAL",
                "message": f"{context_label} expires in {days_remaining:.2f} days (<= crit threshold {crit_days}d)",
            })
        elif days_remaining <= warn_days:
            findings.append({
                "severity": "WARN",
                "code": "CERT_EXPIRING_SOON",
                "message": f"{context_label} expires in {days_remaining:.2f} days (<= warn threshold {warn_days}d)",
            })
    else:
        findings.append({
            "severity": "WARN",
            "code": "UNPARSEABLE_NOT_AFTER",
            "message": f"{context_label} notAfter timestamp could not be parsed",
        })

    # Weak signature algorithm check (MD5 / SHA-1).
    sig_low = (parsed.get("signature_algorithm") or "").lower()
    if any(tok in sig_low for tok in WEAK_SIG_SUBSTRINGS):
        findings.append({
            "severity": "CRITICAL",
            "code": "WEAK_SIGNATURE_ALGORITHM",
            "message": f"{context_label} uses deprecated weak signature algorithm: {parsed.get('signature_algorithm')}",
        })

    # Weak key size check.
    key_type = parsed.get("public_key_algorithm", "")
    bits = parsed.get("public_key_bits")
    if key_type == "RSA" and isinstance(bits, int) and bits < 2048:
        findings.append({
            "severity": "CRITICAL",
            "code": "WEAK_RSA_KEY_SIZE",
            "message": f"{context_label} uses weak RSA key size ({bits} bits < 2048)",
        })
    elif key_type == "DSA" and isinstance(bits, int) and bits < 2048:
        findings.append({
            "severity": "CRITICAL",
            "code": "WEAK_DSA_KEY_SIZE",
            "message": f"{context_label} uses weak DSA key size ({bits} bits < 2048)",
        })
    elif key_type == "EC" and isinstance(bits, int) and bits < 256:
        findings.append({
            "severity": "WARN",
            "code": "WEAK_EC_KEY_SIZE",
            "message": f"{context_label} uses weak EC key size ({bits} bits < 256)",
        })

    # Missing SAN check on non-CA leaf certificates.
    sans = parsed.get("sans", {})
    total_sans = sum(len(v) for v in sans.values())
    if not parsed.get("is_ca") and total_sans == 0:
        findings.append({
            "severity": "WARN",
            "code": "MISSING_SAN",
            "message": f"{context_label} leaf certificate has no Subject Alternative Name (SAN) extension",
        })

    if parsed.get("self_signed") and not parsed.get("is_ca"):
        findings.append({
            "severity": "WARN",
            "code": "SELF_SIGNED_LEAF",
            "message": f"{context_label} is a self-signed leaf certificate (subject == issuer)",
        })

    hostname_match: Optional[Dict[str, Any]] = None
    if hostname is not None:
        hostname_match = match_hostname_against_sans(hostname, sans)
        if not hostname_match["matched"]:
            findings.append({
                "severity": "CRITICAL",
                "code": "HOSTNAME_MISMATCH",
                "message": f"{context_label} SANs do not match requested hostname '{hostname}'",
            })

    parsed["not_yet_valid"] = not_yet_valid
    parsed["expired"] = expired
    parsed["days_remaining"] = days_remaining
    parsed["starts_in_seconds"] = starts_in_seconds
    if hostname_match is not None:
        parsed["hostname_match"] = hostname_match
    return parsed, findings


def _inspect_cert_bytes(
    cert_bytes: bytes,
    *,
    inform: str,
    openssl_bin: str,
    timeout: int,
    now: dt.datetime,
    warn_days: int,
    crit_days: int,
    hostname: Optional[str] = None,
    context_label: str = "certificate",
) -> Tuple[Optional[Dict[str, Any]], List[Dict[str, Any]], Optional[str]]:
    """Run `openssl x509` on certificate bytes via stdin and evaluate findings."""
    argv = [
        openssl_bin,
        "x509",
        "-inform",
        inform,
        "-noout",
        "-text",
        "-certopt",
        "no_sigdump",
        "-dates",
        "-subject",
        "-issuer",
        "-serial",
        "-fingerprint",
        "-sha256",
        "-nameopt",
        "RFC2253",
    ]
    res = _run_cmd(argv, timeout=timeout, input_bytes=cert_bytes)
    if res.missing or res.timed_out or res.returncode != 0:
        err = res.error or res.stderr.strip() or f"openssl x509 exited with status {res.returncode}"
        return None, [], redact_sensitive_text(err)
    parsed = _parse_x509_output(res.stdout)
    evaluated, findings = _evaluate_cert_findings(
        parsed,
        now=now,
        warn_days=warn_days,
        crit_days=crit_days,
        hostname=hostname,
        context_label=context_label,
    )
    return evaluated, findings, None


def _overall_status(findings: Sequence[Dict[str, Any]], *, has_error: bool = False) -> str:
    if has_error:
        return "ERROR"
    best = "OK"
    for item in findings:
        sev = str(item.get("severity", "INFO")).upper()
        if _SEVERITY_ORDER.get(sev, 0) > _SEVERITY_ORDER.get(best, 0):
            best = sev
    if best == "INFO":
        return "OK"
    return best


def _exit_code_for_status(status: str) -> int:
    return 0 if status == "OK" else 1


def _extract_pubkey_sha256_from_pem(pem_output: str) -> Tuple[Optional[str], Optional[str]]:
    """Decode SPKI PUBLIC KEY PEM output to DER and return its SHA-256 hex digest.

    Refuses immediately if any PRIVATE KEY marker appears.
    """
    if _PRIVATE_KEY_HEADER_RE.search(pem_output):
        return None, "refused unexpected private key material in OpenSSL output"
    match = _PEM_PUBKEY_BLOCK_RE.search(pem_output)
    if not match:
        return None, "no PUBLIC KEY PEM block found in OpenSSL output"
    b64_body = "".join(match.group(1).split())
    try:
        der = base64.b64decode(b64_body, validate=True)
    except Exception as exc:
        return None, f"failed decoding public key PEM: {exc}"
    return hashlib.sha256(der).hexdigest(), None


# ---------------------------------------------------------------------------
# Subcommand 1: cert-inspect
# ---------------------------------------------------------------------------
def cmd_cert_inspect(
    cert_path: str,
    *,
    hostname: Optional[str] = None,
    warn_days: int = DEFAULT_WARN_DAYS,
    crit_days: int = DEFAULT_CRIT_DAYS,
    openssl_bin: str = "openssl",
    timeout: int = DEFAULT_TIMEOUT,
    now: Optional[dt.datetime] = None,
) -> Dict[str, Any]:
    path = _validate_path(cert_path, "--cert", must_exist=True, expect_dir=False)
    openssl_bin = _validate_bin(openssl_bin, "--openssl-bin")
    warn_days, crit_days = _validate_days(warn_days, crit_days)
    timeout = _validate_timeout(timeout)
    host_val = _validate_hostname_filter(hostname) if hostname is not None else None
    utc_now = _utc_now(now)

    try:
        raw = _read_file_bounded(path)
    except FileLimitError as exc:
        return {
            "ok": False,
            "command": "cert-inspect",
            "status": "ERROR",
            "path": str(path),
            "error": str(exc),
            "findings": [],
        }

    perms = _stat_permissions(path)
    pem_certs, has_priv, _ = _extract_pem_certificates(raw)
    findings: List[Dict[str, Any]] = []

    if has_priv and not pem_certs:
        return {
            "ok": False,
            "command": "cert-inspect",
            "status": "ERROR",
            "path": str(path),
            "contains_private_key": True,
            "error": "file contains private key material without an X.509 certificate (refused; key material omitted)",
            "findings": [
                {
                    "severity": "CRITICAL",
                    "code": "PRIVATE_KEY_PASSED_AS_CERT",
                    "message": "target file contains a private key without a certificate; use key-match for key checks",
                }
            ],
        }

    if pem_certs:
        inform = "PEM"
        cert_input = pem_certs[0].encode("ascii", errors="strict")
        bundle_count = len(pem_certs)
    else:
        inform = "DER"
        cert_input = raw
        bundle_count = 1

    cert_info, cert_findings, err = _inspect_cert_bytes(
        cert_input,
        inform=inform,
        openssl_bin=openssl_bin,
        timeout=timeout,
        now=utc_now,
        warn_days=warn_days,
        crit_days=crit_days,
        hostname=host_val,
        context_label=path.name,
    )
    if err or cert_info is None:
        return {
            "ok": False,
            "command": "cert-inspect",
            "status": "ERROR",
            "path": str(path),
            "error": err or "failed to parse certificate",
            "findings": findings,
        }

    findings.extend(cert_findings)
    if has_priv:
        findings.append({
            "severity": "WARN",
            "code": "COMBINED_CERT_AND_KEY_FILE",
            "message": f"{path.name} contains both certificate and private key blocks; verify strict permissions",
        })
        if not perms["owner_only"]:
            findings.append({
                "severity": "CRITICAL",
                "code": "INSECURE_COMBINED_KEY_PERMISSIONS",
                "message": (
                    f"{path.name} contains a private key and has group/world permissions "
                    f"({perms['mode_octal']}); expected owner-only (0600/0400)"
                ),
            })

    status = _overall_status(findings)
    return {
        "ok": status == "OK",
        "command": "cert-inspect",
        "status": status,
        "path": str(path),
        "format": inform,
        "bundle_cert_count": bundle_count,
        "contains_private_key": has_priv,
        "file_permissions": perms,
        "certificate": cert_info,
        "thresholds": {"warn_days": warn_days, "crit_days": crit_days},
        "findings": findings,
    }


# ---------------------------------------------------------------------------
# Subcommand 2: chain-verify
# ---------------------------------------------------------------------------
def cmd_chain_verify(
    cert_path: str,
    *,
    chain_path: Optional[str] = None,
    ca_file: Optional[str] = None,
    ca_dir: Optional[str] = None,
    hostname: Optional[str] = None,
    warn_days: int = DEFAULT_WARN_DAYS,
    crit_days: int = DEFAULT_CRIT_DAYS,
    openssl_bin: str = "openssl",
    timeout: int = DEFAULT_TIMEOUT,
    now: Optional[dt.datetime] = None,
) -> Dict[str, Any]:
    path = _validate_path(cert_path, "--cert", must_exist=True, expect_dir=False)
    chain_p = _validate_path(chain_path, "--chain", must_exist=True, expect_dir=False) if chain_path else None
    ca_file_p = _validate_path(ca_file, "--ca-file", must_exist=True, expect_dir=False) if ca_file else None
    ca_dir_p = _validate_path(ca_dir, "--ca-dir", must_exist=True, expect_dir=True) if ca_dir else None
    host_val = _validate_hostname_filter(hostname) if hostname is not None else None
    openssl_bin = _validate_bin(openssl_bin, "--openssl-bin")
    warn_days, crit_days = _validate_days(warn_days, crit_days)
    timeout = _validate_timeout(timeout)
    utc_now = _utc_now(now)

    try:
        raw_main = _read_file_bounded(path)
        raw_chain = _read_file_bounded(chain_p) if chain_p else b""
    except FileLimitError as exc:
        return {
            "ok": False,
            "command": "chain-verify",
            "status": "ERROR",
            "path": str(path),
            "error": str(exc),
            "findings": [],
        }

    main_pems, main_has_priv, _ = _extract_pem_certificates(raw_main)
    chain_pems, _, _ = _extract_pem_certificates(raw_chain) if raw_chain else ([], False, False)

    if not main_pems:
        msg = (
            "file contains private key material without PEM certificates"
            if main_has_priv
            else "no PEM CERTIFICATE blocks found in --cert file"
        )
        return {
            "ok": False,
            "command": "chain-verify",
            "status": "ERROR",
            "path": str(path),
            "error": msg,
            "findings": [],
        }

    all_pems = list(main_pems) + list(chain_pems)
    findings: List[Dict[str, Any]] = []
    chain_entries: List[Dict[str, Any]] = []

    for idx, pem_block in enumerate(all_pems):
        label = f"chain[{idx}]"
        info, cert_findings, err = _inspect_cert_bytes(
            pem_block.encode("ascii", errors="strict"),
            inform="PEM",
            openssl_bin=openssl_bin,
            timeout=timeout,
            now=utc_now,
            warn_days=warn_days,
            crit_days=crit_days,
            hostname=host_val if idx == 0 else None,
            context_label=label,
        )
        if err or info is None:
            return {
                "ok": False,
                "command": "chain-verify",
                "status": "ERROR",
                "path": str(path),
                "error": f"failed inspecting {label}: {err}",
                "findings": findings,
            }
        chain_entries.append({
            "index": idx,
            "subject": info["subject"],
            "issuer": info["issuer"],
            "is_ca": info["is_ca"],
            "self_signed": info["self_signed"],
            "not_before": info["not_before"],
            "not_after": info["not_after"],
            "days_remaining": info["days_remaining"],
            "expired": info["expired"],
            "not_yet_valid": info["not_yet_valid"],
            "signature_algorithm": info["signature_algorithm"],
            "sha256_fingerprint": info["sha256_fingerprint"],
        })
        for f in cert_findings:
            # Avoid duplicate MISSING_SAN / SELF_SIGNED_LEAF noise on CA certs.
            if idx > 0 and f["code"] in ("MISSING_SAN", "SELF_SIGNED_LEAF"):
                continue
            findings.append(f)

    # Chain ordering checks.
    order_ok = True
    if len(chain_entries) > 1:
        if chain_entries[0]["is_ca"] and any(not c["is_ca"] for c in chain_entries[1:]):
            order_ok = False
            findings.append({
                "severity": "CRITICAL",
                "code": "CHAIN_MISORDERED_CA_FIRST",
                "message": "chain[0] is a CA certificate while a non-CA leaf appears later; leaf must come first",
            })
        for idx in range(len(chain_entries) - 1):
            cur = chain_entries[idx]
            nxt = chain_entries[idx + 1]
            if cur["issuer"] != nxt["subject"]:
                order_ok = False
                findings.append({
                    "severity": "CRITICAL",
                    "code": "CHAIN_BROKEN_ORDER",
                    "message": (
                        f"chain[{idx}] issuer ({cur['issuer']}) does not match "
                        f"chain[{idx + 1}] subject ({nxt['subject']})"
                    ),
                })
        if chain_entries[-1]["self_signed"] and chain_entries[-1]["is_ca"]:
            findings.append({
                "severity": "WARN",
                "code": "ROOT_INCLUDED_IN_BUNDLE",
                "message": "self-signed root CA is bundled in server chain; usually unnecessary and adds handshake overhead",
            })
    else:
        leaf = chain_entries[0]
        if not leaf["self_signed"] and not leaf["is_ca"]:
            findings.append({
                "severity": "WARN",
                "code": "MISSING_INTERMEDIATE_CHAIN",
                "message": "bundle contains only a single non-self-signed leaf cert with no --chain intermediates",
            })

    # Run `openssl verify` safely with leaf and intermediates split into temp files.
    verified = False
    verify_detail = ""
    with tempfile.TemporaryDirectory(prefix="tls_verify_") as tmpdir:
        leaf_file = Path(tmpdir) / "leaf.pem"
        leaf_file.write_text(all_pems[0] + "\n", encoding="ascii")
        os.chmod(str(leaf_file), 0o600)

        base_argv = [openssl_bin, "verify"]
        if ca_file_p is not None:
            base_argv.extend(["-CAfile", str(ca_file_p)])
        if ca_dir_p is not None:
            base_argv.extend(["-CApath", str(ca_dir_p)])
        if len(all_pems) > 1:
            untrusted_file = Path(tmpdir) / "untrusted.pem"
            untrusted_file.write_text("\n".join(all_pems[1:]) + "\n", encoding="ascii")
            os.chmod(str(untrusted_file), 0o600)
            base_argv.extend(["-untrusted", str(untrusted_file)])

        host_args: List[str] = []
        if host_val is not None:
            try:
                ipaddress.ip_address(host_val)
                host_args = ["-verify_ip", host_val]
            except ValueError:
                verify_dns = host_val[:-1] if host_val.endswith(".") else host_val
                host_args = ["-verify_hostname", verify_dns]

        vres = _run_cmd(base_argv + host_args + [str(leaf_file)], timeout=timeout)
        if host_args and vres.returncode != 0 and not vres.missing and not vres.timed_out:
            low_opt_err = (vres.stdout + "\n" + vres.stderr).lower()
            if any(
                marker in low_opt_err
                for marker in ("usage: verify", "unknown option", "unrecognized option", "invalid option")
            ):
                # LibreSSL or older OpenSSL without -verify_hostname/-verify_ip:
                # retry chain trust check and rely on Python RFC 6125/2818 SAN check on chain[0].
                vres = _run_cmd(base_argv + [str(leaf_file)], timeout=timeout)
        combined_out = (vres.stdout + "\n" + vres.stderr).strip()
        verify_detail = redact_sensitive_text(combined_out)
        if vres.missing or vres.timed_out:
            return {
                "ok": False,
                "command": "chain-verify",
                "status": "ERROR",
                "path": str(path),
                "error": vres.error or verify_detail,
                "findings": findings,
            }
        if vres.returncode == 0 and ": OK" in vres.stdout:
            verified = True
        else:
            verified = False
            low_err = combined_out.lower()
            if "unable to get local issuer certificate" in low_err or "unable to verify the first certificate" in low_err:
                code = "UNTRUSTED_OR_MISSING_ISSUER"
            elif "self-signed certificate" in low_err or "self signed certificate" in low_err:
                code = "UNTRUSTED_SELF_SIGNED"
            elif "has expired" in low_err:
                code = "VERIFY_EXPIRED"
            elif "not yet valid" in low_err:
                code = "VERIFY_NOT_YET_VALID"
            elif "hostname mismatch" in low_err or "ip address mismatch" in low_err:
                code = "VERIFY_HOSTNAME_MISMATCH"
            else:
                code = "CHAIN_VERIFY_FAILED"
            findings.append({
                "severity": "CRITICAL",
                "code": code,
                "message": f"openssl verify failed: {verify_detail[:280]}",
            })

    status = _overall_status(findings)
    return {
        "ok": status == "OK",
        "command": "chain-verify",
        "status": status,
        "path": str(path),
        "chain_length": len(chain_entries),
        "order_ok": order_ok,
        "verified": verified,
        "verify_detail": verify_detail[:500],
        "chain": chain_entries,
        "findings": findings,
    }


# ---------------------------------------------------------------------------
# Subcommand 3: key-match
# ---------------------------------------------------------------------------
def cmd_key_match(
    cert_path: str,
    key_path: str,
    *,
    openssl_bin: str = "openssl",
    timeout: int = DEFAULT_TIMEOUT,
) -> Dict[str, Any]:
    cert_p = _validate_path(cert_path, "--cert", must_exist=True, expect_dir=False)
    key_p = _validate_path(key_path, "--key", must_exist=True, expect_dir=False)
    openssl_bin = _validate_bin(openssl_bin, "--openssl-bin")
    timeout = _validate_timeout(timeout)

    findings: List[Dict[str, Any]] = []
    key_perms = _stat_permissions(key_p)
    if not key_perms["owner_only"]:
        scope = []
        if key_perms["group_accessible"]:
            scope.append("group")
        if key_perms["world_accessible"]:
            scope.append("world")
        findings.append({
            "severity": "CRITICAL",
            "code": "INSECURE_PRIVATE_KEY_PERMISSIONS",
            "message": (
                f"private key {key_p.name} is {'/'.join(scope)}-accessible "
                f"(mode {key_perms['mode_octal']}; mode & 0o077 != 0); restrict to 0600 or 0400"
            ),
        })

    try:
        raw_cert = _read_file_bounded(cert_p)
        raw_key_head = _read_file_bounded(key_p, max_bytes=MAX_FILE_BYTES)
    except FileLimitError as exc:
        return {
            "ok": False,
            "command": "key-match",
            "status": "ERROR",
            "cert_path": str(cert_p),
            "key_path": str(key_p),
            "key_permissions": key_perms,
            "error": str(exc),
            "findings": findings,
        }

    pem_certs, cert_has_priv, _ = _extract_pem_certificates(raw_cert)
    if cert_has_priv and not pem_certs:
        return {
            "ok": False,
            "command": "key-match",
            "status": "ERROR",
            "cert_path": str(cert_p),
            "key_path": str(key_p),
            "key_permissions": key_perms,
            "error": "--cert file contains private key material without an X.509 certificate",
            "findings": findings,
        }

    # Check if key is encrypted without storing or returning key bytes.
    key_is_encrypted = bool(_ENCRYPTED_KEY_HEADER_RE.search(raw_key_head.decode("latin-1", errors="replace")))
    del raw_key_head  # Drop reference immediately.

    # Extract public key from certificate (only leaf cert bytes passed via stdin).
    if pem_certs:
        cert_argv = [openssl_bin, "x509", "-inform", "PEM", "-pubkey", "-noout"]
        cert_in = pem_certs[0].encode("ascii", errors="strict")
    else:
        cert_argv = [openssl_bin, "x509", "-inform", "DER", "-pubkey", "-noout"]
        cert_in = raw_cert
    cert_res = _run_cmd(cert_argv, timeout=timeout, input_bytes=cert_in)
    if cert_res.missing or cert_res.timed_out or cert_res.returncode != 0:
        return {
            "ok": False,
            "command": "key-match",
            "status": "ERROR",
            "cert_path": str(cert_p),
            "key_path": str(key_p),
            "key_permissions": key_perms,
            "error": redact_sensitive_text(cert_res.error or cert_res.stderr.strip() or "failed reading cert public key"),
            "findings": findings,
        }
    cert_pub_sha256, cert_pub_err = _extract_pubkey_sha256_from_pem(cert_res.stdout)
    if cert_pub_err or cert_pub_sha256 is None:
        return {
            "ok": False,
            "command": "key-match",
            "status": "ERROR",
            "cert_path": str(cert_p),
            "key_path": str(key_p),
            "key_permissions": key_perms,
            "error": cert_pub_err or "could not derive certificate public key hash",
            "findings": findings,
        }

    if key_is_encrypted:
        findings.append({
            "severity": "WARN",
            "code": "ENCRYPTED_PRIVATE_KEY",
            "message": "private key is passphrase-encrypted; non-interactive public-key derivation skipped (never pass secrets via CLI)",
        })
        status = _overall_status(findings)
        return {
            "ok": False,
            "command": "key-match",
            "status": status,
            "cert_path": str(cert_p),
            "key_path": str(key_p),
            "match": False,
            "encrypted_key": True,
            "cert_pubkey_sha256": cert_pub_sha256,
            "key_pubkey_sha256": None,
            "key_permissions": key_perms,
            "findings": findings,
        }

    # Derive ONLY the public key from the private key via OpenSSL (-passin pass: prevents TTY hang).
    key_argv = [openssl_bin, "pkey", "-in", str(key_p), "-pubout", "-passin", "pass:"]
    key_res = _run_cmd(key_argv, timeout=timeout)
    if key_res.missing or key_res.timed_out or key_res.returncode != 0:
        err_low = key_res.stderr.lower()
        if "bad decrypt" in err_low or "pass phrase" in err_low or "unable to load" in err_low and "encrypted" in err_low:
            findings.append({
                "severity": "WARN",
                "code": "ENCRYPTED_PRIVATE_KEY",
                "message": "private key requires a passphrase; non-interactive derivation skipped",
            })
            return {
                "ok": False,
                "command": "key-match",
                "status": _overall_status(findings),
                "cert_path": str(cert_p),
                "key_path": str(key_p),
                "match": False,
                "encrypted_key": True,
                "cert_pubkey_sha256": cert_pub_sha256,
                "key_pubkey_sha256": None,
                "key_permissions": key_perms,
                "findings": findings,
            }
        return {
            "ok": False,
            "command": "key-match",
            "status": "ERROR",
            "cert_path": str(cert_p),
            "key_path": str(key_p),
            "key_permissions": key_perms,
            "error": redact_sensitive_text(key_res.error or key_res.stderr.strip() or "failed deriving public key from private key"),
            "findings": findings,
        }

    key_pub_sha256, key_pub_err = _extract_pubkey_sha256_from_pem(key_res.stdout)
    if key_pub_err or key_pub_sha256 is None:
        return {
            "ok": False,
            "command": "key-match",
            "status": "ERROR",
            "cert_path": str(cert_p),
            "key_path": str(key_p),
            "key_permissions": key_perms,
            "error": key_pub_err or "could not derive private key public hash",
            "findings": findings,
        }

    matched = hmac.compare_digest(cert_pub_sha256, key_pub_sha256)
    if not matched:
        findings.append({
            "severity": "CRITICAL",
            "code": "KEY_CERT_MISMATCH",
            "message": "certificate public key SHA-256 does not match private key derived public key SHA-256",
        })

    status = _overall_status(findings)
    return {
        "ok": status == "OK",
        "command": "key-match",
        "status": status,
        "cert_path": str(cert_p),
        "key_path": str(key_p),
        "match": matched,
        "encrypted_key": False,
        "cert_pubkey_sha256": cert_pub_sha256,
        "key_pubkey_sha256": key_pub_sha256,
        "key_permissions": key_perms,
        "findings": findings,
    }


# ---------------------------------------------------------------------------
# Subcommand 4: scan-dir
# ---------------------------------------------------------------------------
def cmd_scan_dir(
    dir_path: str,
    *,
    warn_days: int = DEFAULT_WARN_DAYS,
    crit_days: int = DEFAULT_CRIT_DAYS,
    max_files: int = DEFAULT_MAX_FILES,
    openssl_bin: str = "openssl",
    timeout: int = DEFAULT_TIMEOUT,
    now: Optional[dt.datetime] = None,
) -> Dict[str, Any]:
    root = _validate_path(dir_path, "--dir", must_exist=True, expect_dir=True, reject_symlink=True)
    warn_days, crit_days = _validate_days(warn_days, crit_days)
    max_files = _validate_max_files(max_files)
    openssl_bin = _validate_bin(openssl_bin, "--openssl-bin")
    timeout = _validate_timeout(timeout)
    utc_now = _utc_now(now)

    real_root = os.path.realpath(str(root))
    skipped_symlinks: List[str] = []
    certificates: List[Dict[str, Any]] = []
    key_files: List[Dict[str, Any]] = []
    findings: List[Dict[str, Any]] = []
    errors: List[Dict[str, str]] = []
    truncated = False
    scanned_count = 0

    for current_dir, dirnames, filenames in os.walk(str(root), followlinks=False):
        rel_dir = os.path.relpath(current_dir, str(root))
        depth = 0 if rel_dir == "." else rel_dir.count(os.sep) + 1
        if depth >= MAX_SCAN_DEPTH:
            dirnames[:] = []

        # Prune symlinked subdirectories so walk never escapes root.
        safe_dirs: List[str] = []
        for dname in sorted(dirnames):
            full_d = os.path.join(current_dir, dname)
            if os.path.islink(full_d):
                skipped_symlinks.append(full_d)
            else:
                safe_dirs.append(dname)
        dirnames[:] = safe_dirs

        for fname in sorted(filenames):
            full_f = os.path.join(current_dir, fname)
            if os.path.islink(full_f):
                skipped_symlinks.append(full_f)
                continue

            ext = os.path.splitext(fname)[1].lower()
            if ext not in CERT_EXTENSIONS and ext not in KEY_EXTENSIONS:
                continue

            # Defense-in-depth containment check.
            try:
                if os.path.commonpath([real_root, os.path.realpath(full_f)]) != real_root:
                    skipped_symlinks.append(full_f)
                    continue
            except ValueError:
                continue

            if scanned_count >= max_files:
                truncated = True
                break
            scanned_count += 1

            fpath = Path(full_f)
            if ext in KEY_EXTENSIONS:
                try:
                    perms = _stat_permissions(fpath, nofollow=True)
                except (FileLimitError, OSError) as exc:
                    if "symlink" in str(exc).lower():
                        skipped_symlinks.append(full_f)
                    else:
                        errors.append({"path": full_f, "error": str(exc)})
                    continue
                key_entry = {"path": full_f, "permissions": perms}
                key_files.append(key_entry)
                if not perms["owner_only"]:
                    findings.append({
                        "severity": "CRITICAL",
                        "code": "INSECURE_PRIVATE_KEY_PERMISSIONS",
                        "path": full_f,
                        "message": (
                            f"private key {full_f} has group/world permissions "
                            f"({perms['mode_octal']}); restrict to 0600 or 0400"
                        ),
                    })
                continue

            # Inspect cert candidate; if PEM contains only a private key, audit permissions only.
            try:
                raw = _read_file_bounded(fpath, nofollow=True)
                perms = _stat_permissions(fpath, nofollow=True)
            except (FileLimitError, OSError) as exc:
                if "symlink" in str(exc).lower() or "too many levels" in str(exc).lower():
                    skipped_symlinks.append(full_f)
                else:
                    errors.append({"path": full_f, "error": str(exc)})
                continue

            pem_certs, has_priv, _ = _extract_pem_certificates(raw)
            if has_priv and not pem_certs:
                key_files.append({"path": full_f, "permissions": perms})
                if not perms["owner_only"]:
                    findings.append({
                        "severity": "CRITICAL",
                        "code": "INSECURE_PRIVATE_KEY_PERMISSIONS",
                        "path": full_f,
                        "message": (
                            f"private key {full_f} has group/world permissions "
                            f"({perms['mode_octal']}); restrict to 0600 or 0400"
                        ),
                    })
                continue

            if pem_certs:
                inform = "PEM"
                cert_input = pem_certs[0].encode("ascii", errors="strict")
            else:
                inform = "DER"
                cert_input = raw

            cert_info, cert_findings, err = _inspect_cert_bytes(
                cert_input,
                inform=inform,
                openssl_bin=openssl_bin,
                timeout=timeout,
                now=utc_now,
                warn_days=warn_days,
                crit_days=crit_days,
                context_label=full_f,
            )
            if err or cert_info is None:
                errors.append({"path": full_f, "error": err or "unparseable certificate"})
                continue

            if has_priv and not perms["owner_only"]:
                cert_findings.append({
                    "severity": "CRITICAL",
                    "code": "INSECURE_COMBINED_KEY_PERMISSIONS",
                    "message": (
                        f"combined cert+key {full_f} has group/world permissions "
                        f"({perms['mode_octal']}); restrict to 0600 or 0400"
                    ),
                })

            cert_status = _overall_status(cert_findings)
            certificates.append({
                "path": full_f,
                "status": cert_status,
                "subject": cert_info["subject"],
                "not_before": cert_info["not_before"],
                "not_after": cert_info["not_after"],
                "days_remaining": cert_info["days_remaining"],
                "expired": cert_info["expired"],
                "not_yet_valid": cert_info["not_yet_valid"],
                "signature_algorithm": cert_info["signature_algorithm"],
                "public_key_algorithm": cert_info["public_key_algorithm"],
                "public_key_bits": cert_info["public_key_bits"],
                "contains_private_key": has_priv,
            })
            for f in cert_findings:
                enriched = dict(f)
                enriched["path"] = full_f
                findings.append(enriched)

        if truncated:
            break

    if truncated:
        findings.append({
            "severity": "WARN",
            "code": "SCAN_LIMIT_REACHED",
            "message": f"scan stopped after reaching --max-files limit ({max_files})",
        })

    counts = {
        "certificates_scanned": len(certificates),
        "keys_audited": len(key_files),
        "expired": sum(1 for c in certificates if c["expired"]),
        "not_yet_valid": sum(1 for c in certificates if c["not_yet_valid"]),
        "expiring_crit": sum(
            1
            for c in certificates
            if not c["expired"]
            and c["days_remaining"] is not None
            and c["days_remaining"] <= crit_days
        ),
        "expiring_warn": sum(
            1
            for c in certificates
            if not c["expired"]
            and c["days_remaining"] is not None
            and crit_days < c["days_remaining"] <= warn_days
        ),
        "insecure_keys": sum(1 for k in key_files if not k["permissions"]["owner_only"]),
        "skipped_symlinks": len(skipped_symlinks),
        "errors": len(errors),
    }

    status = _overall_status(findings, has_error=bool(errors) and not certificates and not key_files)
    return {
        "ok": status == "OK" and not errors,
        "command": "scan-dir",
        "status": status if not (status == "OK" and errors) else "WARN",
        "directory": str(root),
        "counts": counts,
        "truncated": truncated,
        "skipped_symlinks": skipped_symlinks[:100],
        "certificates": certificates,
        "keys": key_files,
        "errors": errors[:50],
        "findings": findings,
    }


# ---------------------------------------------------------------------------
# Subcommand 5: endpoint
# ---------------------------------------------------------------------------
def _parse_s_client_output(stdout: str, stderr: str) -> Dict[str, Any]:
    """Parse `openssl s_client -showcerts` handshake protocol, cipher, verify code, and PEM chain."""
    combined = stdout + "\n" + stderr
    protocol = ""
    cipher = ""
    verify_code: Optional[int] = None
    verify_msg = ""

    m_proto = re.search(r"^\s*Protocol\s*:\s*(\S+)", stdout, re.MULTILINE)
    if m_proto:
        protocol = m_proto.group(1).strip()
    m_cipher = re.search(r"^\s*Cipher\s*:\s*(\S+)", stdout, re.MULTILINE)
    if m_cipher:
        cipher = m_cipher.group(1).strip()

    if not protocol or not cipher:
        m_new = re.search(r"New,\s*([^,\s]+),\s*Cipher is\s*(\S+)", combined)
        if m_new:
            if not protocol:
                protocol = m_new.group(1).strip()
            if not cipher:
                cipher = m_new.group(2).strip()

    m_ver = re.search(r"Verify return code:\s*(\d+)\s*\(([^)\r\n]+)\)", combined)
    if m_ver:
        verify_code = int(m_ver.group(1))
        verify_msg = m_ver.group(2).strip()

    certs = _PEM_CERT_BLOCK_RE.findall(stdout)
    return {
        "protocol": protocol,
        "cipher": cipher,
        "verify_return_code": verify_code,
        "verify_return_message": verify_msg,
        "peer_certs_pem": certs,
    }


def _is_weak_cipher(cipher: str) -> bool:
    if not cipher:
        return False
    low = cipher.lower()
    if low in ("(none)", "none", "0000"):
        return True
    parts = [p for p in re.split(r"[^a-z0-9]+", low) if p]
    for tok in WEAK_CIPHER_TOKENS:
        if tok in parts:
            return True
    return False


def cmd_endpoint(
    host: str,
    *,
    port: int = 443,
    sni: Optional[str] = None,
    ca_file: Optional[str] = None,
    warn_days: int = DEFAULT_WARN_DAYS,
    crit_days: int = DEFAULT_CRIT_DAYS,
    openssl_bin: str = "openssl",
    timeout: int = DEFAULT_TIMEOUT,
    now: Optional[dt.datetime] = None,
) -> Dict[str, Any]:
    norm_host, host_is_ip = _validate_host(host, "--host")
    port = _validate_port(port)
    sni_val: Optional[str] = None
    if sni is not None:
        sni_val = _validate_sni(sni, "--sni")
    elif not host_is_ip:
        sni_val = norm_host
    ca_file_p = _validate_path(ca_file, "--ca-file", must_exist=True, expect_dir=False) if ca_file else None
    warn_days, crit_days = _validate_days(warn_days, crit_days)
    openssl_bin = _validate_bin(openssl_bin, "--openssl-bin")
    timeout = _validate_timeout(timeout)
    utc_now = _utc_now(now)

    connect_target = f"[{norm_host}]:{port}" if ":" in norm_host else f"{norm_host}:{port}"
    argv = [openssl_bin, "s_client", "-connect", connect_target, "-showcerts"]
    if sni_val is not None:
        argv.extend(["-servername", sni_val])
    if ca_file_p is not None:
        argv.extend(["-CAfile", str(ca_file_p)])

    res = _run_cmd(argv, timeout=timeout, input_text="")
    if res.missing or res.timed_out:
        return {
            "ok": False,
            "command": "endpoint",
            "status": "ERROR",
            "host": norm_host,
            "port": port,
            "sni": sni_val,
            "error": res.error,
            "findings": [],
        }

    parsed = _parse_s_client_output(res.stdout, res.stderr)
    peer_pems: List[str] = parsed["peer_certs_pem"]
    protocol: str = parsed["protocol"]
    cipher: str = parsed["cipher"]
    verify_code: Optional[int] = parsed["verify_return_code"]
    verify_msg: str = parsed["verify_return_message"]

    if not peer_pems and not protocol:
        err_msg = redact_sensitive_text(
            res.stderr.strip() or res.stdout.strip() or f"TLS handshake failed (exit {res.returncode})"
        )
        return {
            "ok": False,
            "command": "endpoint",
            "status": "ERROR",
            "host": norm_host,
            "port": port,
            "sni": sni_val,
            "error": err_msg[:400],
            "findings": [],
        }

    findings: List[Dict[str, Any]] = []
    if protocol.lower() in DEPRECATED_PROTOCOLS:
        findings.append({
            "severity": "CRITICAL",
            "code": "DEPRECATED_TLS_PROTOCOL",
            "message": f"endpoint negotiated deprecated protocol {protocol}; enforce TLSv1.2+ / TLSv1.3",
        })
    if _is_weak_cipher(cipher):
        findings.append({
            "severity": "CRITICAL",
            "code": "WEAK_CIPHER_SUITE",
            "message": f"endpoint negotiated weak cipher suite: {cipher}",
        })
    if verify_code is None:
        findings.append({
            "severity": "WARN",
            "code": "ENDPOINT_VERIFY_CODE_MISSING",
            "message": "OpenSSL s_client output did not include a Verify return code; chain trust status is indeterminate",
        })
    elif verify_code != 0:
        findings.append({
            "severity": "CRITICAL",
            "code": "ENDPOINT_VERIFY_FAILED",
            "message": f"OpenSSL chain verification failed: code {verify_code} ({verify_msg})",
        })

    leaf_info: Optional[Dict[str, Any]] = None
    presented_intermediates: List[Dict[str, Any]] = []
    expected_host = sni_val or norm_host
    if peer_pems:
        leaf_info, leaf_findings, leaf_err = _inspect_cert_bytes(
            peer_pems[0].encode("ascii", errors="strict"),
            inform="PEM",
            openssl_bin=openssl_bin,
            timeout=timeout,
            now=utc_now,
            warn_days=warn_days,
            crit_days=crit_days,
            hostname=expected_host,
            context_label=f"{norm_host}:{port}",
        )
        if leaf_err:
            findings.append({
                "severity": "WARN",
                "code": "LEAF_PARSE_ERROR",
                "message": f"failed inspecting peer leaf cert: {leaf_err}",
            })
        else:
            findings.extend(leaf_findings)
        if len(peer_pems) == 1 and leaf_info and not leaf_info.get("self_signed"):
            findings.append({
                "severity": "WARN",
                "code": "MISSING_INTERMEDIATE_CHAIN",
                "message": "server presented only 1 leaf certificate without intermediate chain",
            })

        # Inspect presented intermediate certificates for expiry, notBefore, and weak crypto.
        for idx, inter_pem in enumerate(peer_pems[1:], start=1):
            inter_info, inter_findings, inter_err = _inspect_cert_bytes(
                inter_pem.encode("ascii", errors="strict"),
                inform="PEM",
                openssl_bin=openssl_bin,
                timeout=timeout,
                now=utc_now,
                warn_days=warn_days,
                crit_days=crit_days,
                hostname=None,
                context_label=f"{norm_host}:{port} chain[{idx}]",
            )
            if inter_err or inter_info is None:
                findings.append({
                    "severity": "WARN",
                    "code": "INTERMEDIATE_PARSE_ERROR",
                    "message": f"failed inspecting peer chain[{idx}]: {inter_err}",
                })
                continue
            presented_intermediates.append({
                "index": idx,
                "subject": inter_info["subject"],
                "issuer": inter_info["issuer"],
                "not_before": inter_info["not_before"],
                "not_after": inter_info["not_after"],
                "days_remaining": inter_info["days_remaining"],
                "expired": inter_info["expired"],
                "not_yet_valid": inter_info["not_yet_valid"],
                "signature_algorithm": inter_info["signature_algorithm"],
            })
            for f in inter_findings:
                if f["code"] in ("MISSING_SAN", "SELF_SIGNED_LEAF"):
                    continue
                findings.append(f)

    status = _overall_status(findings)
    return {
        "ok": status == "OK",
        "command": "endpoint",
        "status": status,
        "host": norm_host,
        "port": port,
        "sni": sni_val,
        "protocol": protocol,
        "cipher": cipher,
        "verify_return_code": verify_code,
        "verify_return_message": verify_msg,
        "presented_chain_length": len(peer_pems),
        "leaf_certificate": leaf_info,
        "presented_intermediates": presented_intermediates,
        "findings": findings,
    }


# ---------------------------------------------------------------------------
# Subcommand 6: renewal-preflight
# ---------------------------------------------------------------------------
def _probe_tool_version(bin_name: str, version_flag: str, timeout: int) -> Dict[str, Any]:
    resolved = shutil.which(bin_name) if "/" not in bin_name else (bin_name if os.path.isfile(bin_name) else None)
    if not resolved:
        return {"installed": False, "path": None, "version": None}
    res = _run_cmd([resolved, version_flag], timeout=timeout)
    out = (res.stdout.strip() or res.stderr.strip()).splitlines()
    ver_line = redact_sensitive_text(out[0]) if out else ""
    return {
        "installed": not res.missing,
        "path": resolved,
        "version": ver_line or None,
        "returncode": res.returncode,
    }


def _parse_certbot_renewal_conf(
    path: Path, *, nofollow: bool = True
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """Parse non-secret metadata from a Certbot renewal .conf file and audit DNS credential perms."""
    raw = _read_file_bounded(path, max_bytes=256 * 1024, nofollow=nofollow)
    text = raw.decode("utf-8", errors="replace")
    safe_keys = {
        "authenticator",
        "installer",
        "cert",
        "fullchain",
        "privkey",
        "chain",
        "server",
        "pref_challs",
        "key_type",
        "renew_before_expiry",
        "pre_hook",
        "post_hook",
        "deploy_hook",
    }
    meta: Dict[str, Any] = {"file": str(path), "name": path.stem}
    findings: List[Dict[str, Any]] = []
    cred_paths: List[str] = []

    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("["):
            continue
        if "=" not in stripped:
            continue
        k, v = stripped.split("=", 1)
        key = k.strip().lower()
        val = v.strip()
        if key in safe_keys:
            meta[key] = redact_sensitive_text(val)
        elif key == "account":
            meta["has_account"] = bool(val)
        elif key.endswith("_credentials"):
            cred_paths.append(val)
            meta["credentials_file"] = val

    # Audit permissions of any referenced DNS credentials file WITHOUT reading its contents.
    for cred_raw in cred_paths:
        if not cred_raw or cred_raw.startswith("-") or ".." in Path(cred_raw).parts:
            findings.append({
                "severity": "WARN",
                "code": "INVALID_CREDENTIALS_PATH",
                "message": f"renewal config {path.name} references unsafe credentials path",
            })
            continue
        cred_is_link = os.path.islink(cred_raw)
        if cred_is_link:
            findings.append({
                "severity": "WARN",
                "code": "SYMLINKED_ACME_CREDENTIALS_FILE",
                "message": f"ACME DNS credentials path referenced by {path.name} is a symlink: {cred_raw}",
            })
        if os.path.exists(cred_raw):
            try:
                cperms = _stat_permissions(Path(cred_raw), nofollow=not cred_is_link)
                meta["credentials_permissions"] = cperms
                if not cperms["owner_only"]:
                    findings.append({
                        "severity": "CRITICAL",
                        "code": "INSECURE_ACME_CREDENTIALS_PERMS",
                        "message": (
                            f"ACME DNS credentials file {cred_raw} is group/world-accessible "
                            f"(mode {cperms['mode_octal']}); restrict to 0600"
                        ),
                    })
            except (FileLimitError, OSError) as exc:
                findings.append({
                    "severity": "WARN",
                    "code": "ACME_CREDENTIALS_STAT_ERROR",
                    "message": f"failed checking permissions for ACME credentials {cred_raw}: {exc}",
                })
        else:
            findings.append({
                "severity": "WARN",
                "code": "MISSING_ACME_CREDENTIALS_FILE",
                "message": f"ACME credentials file referenced by {path.name} does not exist: {cred_raw}",
            })

    # Audit private key permissions if referenced and present.
    privkey_path = meta.get("privkey")
    if isinstance(privkey_path, str) and privkey_path and os.path.exists(privkey_path) and ".." not in Path(privkey_path).parts:
        try:
            kperms = _stat_permissions(Path(privkey_path))
            meta["privkey_permissions"] = kperms
            if not kperms["owner_only"]:
                findings.append({
                    "severity": "CRITICAL",
                    "code": "INSECURE_PRIVATE_KEY_PERMISSIONS",
                    "message": (
                        f"private key {privkey_path} referenced by {path.name} has "
                        f"mode {kperms['mode_octal']}; restrict to 0600"
                    ),
                })
        except OSError:
            pass

    return meta, findings


def cmd_renewal_preflight(
    *,
    certbot_bin: str = "certbot",
    acme_sh_bin: str = "acme.sh",
    renewal_dir: Optional[str] = None,
    cert_path: Optional[str] = None,
    services: Optional[str] = None,
    warn_days: int = DEFAULT_WARN_DAYS,
    crit_days: int = DEFAULT_CRIT_DAYS,
    openssl_bin: str = "openssl",
    timeout: int = DEFAULT_TIMEOUT,
    now: Optional[dt.datetime] = None,
) -> Dict[str, Any]:
    certbot_bin = _validate_bin(certbot_bin, "--certbot-bin")
    acme_sh_bin = _validate_bin(acme_sh_bin, "--acme-sh-bin")
    openssl_bin = _validate_bin(openssl_bin, "--openssl-bin")
    warn_days, crit_days = _validate_days(warn_days, crit_days)
    timeout = _validate_timeout(timeout)

    rdir_explicit = renewal_dir is not None
    rdir_str = renewal_dir if renewal_dir is not None else "/etc/letsencrypt/renewal"
    rdir_path = _validate_path(
        rdir_str,
        "--renewal-dir",
        must_exist=rdir_explicit,
        expect_dir=True,
        reject_symlink=True,
    )

    service_list: List[str] = []
    if services is not None:
        _validate_non_option(services, "--services", max_len=512)
        for item in services.split(","):
            svc = item.strip()
            if not svc:
                continue
            if not _SERVICE_NAME_RE.match(svc) or svc.startswith("-"):
                raise ValidationError(f"invalid service name in --services: {svc}")
            service_list.append(svc)

    certbot_info = _probe_tool_version(certbot_bin, "--version", timeout)
    acme_sh_info = _probe_tool_version(acme_sh_bin, "--version", timeout)

    findings: List[Dict[str, Any]] = []
    renewal_configs: List[Dict[str, Any]] = []
    skipped_symlinks: List[str] = []
    rdir_present = os.path.isdir(str(rdir_path)) and not os.path.islink(str(rdir_path))

    if rdir_present:
        try:
            entries = sorted(os.listdir(str(rdir_path)))
        except OSError as exc:
            findings.append({
                "severity": "WARN",
                "code": "RENEWAL_DIR_UNREADABLE",
                "message": f"cannot list renewal directory {rdir_path}: {exc}",
            })
            entries = []
        for fname in entries[:DEFAULT_MAX_FILES]:
            if not fname.endswith(".conf"):
                continue
            full_p = os.path.join(str(rdir_path), fname)
            if os.path.islink(full_p):
                skipped_symlinks.append(full_p)
                continue
            try:
                meta, cfindings = _parse_certbot_renewal_conf(Path(full_p))
                renewal_configs.append(meta)
                findings.extend(cfindings)
            except (FileLimitError, OSError) as exc:
                findings.append({
                    "severity": "WARN",
                    "code": "RENEWAL_CONF_READ_ERROR",
                    "message": f"failed reading {fname}: {exc}",
                })

    if not certbot_info["installed"] and not acme_sh_info["installed"]:
        findings.append({
            "severity": "WARN",
            "code": "NO_ACME_CLIENT_FOUND",
            "message": "neither certbot nor acme.sh was found in PATH; manual or external renewal workflow required",
        })

    cert_report: Optional[Dict[str, Any]] = None
    renewal_due: Optional[bool] = None
    if cert_path is not None:
        cert_report = cmd_cert_inspect(
            cert_path,
            warn_days=warn_days,
            crit_days=crit_days,
            openssl_bin=openssl_bin,
            timeout=timeout,
            now=now,
        )
        if cert_report.get("certificate"):
            cinfo = cert_report["certificate"]
            days_rem = cinfo.get("days_remaining")
            renewal_due = bool(
                cinfo.get("expired") or (days_rem is not None and days_rem <= warn_days)
            )
        findings.extend(cert_report.get("findings", []))

    dry_run_commands: List[str] = []
    if certbot_info["installed"]:
        dry_run_commands.append("sudo certbot renew --dry-run")
    if acme_sh_info["installed"]:
        dry_run_commands.append("acme.sh --list  # then: acme.sh --renew -d <domain> --staging")

    reload_checklist = []
    for svc in service_list:
        if svc in ("nginx", "openresty"):
            reload_checklist.append(f"{svc} -t && sudo systemctl reload {svc}")
        elif svc == "haproxy":
            reload_checklist.append("haproxy -c -f /etc/haproxy/haproxy.cfg && sudo systemctl reload haproxy")
        elif svc in ("apache2", "httpd"):
            reload_checklist.append(f"apachectl configtest && sudo systemctl reload {svc}")
        else:
            reload_checklist.append(f"sudo systemctl reload {svc}")

    status = _overall_status(findings)
    return {
        "ok": status == "OK",
        "command": "renewal-preflight",
        "status": status,
        "read_only": True,
        "tools": {"certbot": certbot_info, "acme_sh": acme_sh_info},
        "renewal_dir": str(rdir_path),
        "renewal_dir_present": rdir_present,
        "renewal_configs": renewal_configs,
        "skipped_symlinks": skipped_symlinks,
        "certificate_check": cert_report,
        "renewal_due": renewal_due,
        "recommended_dry_run": dry_run_commands,
        "reload_checklist": reload_checklist,
        "findings": findings,
    }


# ---------------------------------------------------------------------------
# Subcommand 7: summary
# ---------------------------------------------------------------------------
def cmd_summary(
    *,
    cert_path: Optional[str] = None,
    key_path: Optional[str] = None,
    dir_path: Optional[str] = None,
    host: Optional[str] = None,
    port: int = 443,
    sni: Optional[str] = None,
    ca_file: Optional[str] = None,
    hostname: Optional[str] = None,
    renewal_dir: Optional[str] = None,
    warn_days: int = DEFAULT_WARN_DAYS,
    crit_days: int = DEFAULT_CRIT_DAYS,
    max_files: int = DEFAULT_MAX_FILES,
    openssl_bin: str = "openssl",
    certbot_bin: str = "certbot",
    acme_sh_bin: str = "acme.sh",
    timeout: int = DEFAULT_TIMEOUT,
    now: Optional[dt.datetime] = None,
) -> Dict[str, Any]:
    openssl_bin = _validate_bin(openssl_bin, "--openssl-bin")
    timeout = _validate_timeout(timeout)
    warn_days, crit_days = _validate_days(warn_days, crit_days)

    openssl_info = _probe_tool_version(openssl_bin, "version", timeout)
    sections: Dict[str, Any] = {}
    all_findings: List[Dict[str, Any]] = []
    has_error = False

    if not openssl_info["installed"]:
        has_error = True
        all_findings.append({
            "severity": "CRITICAL",
            "code": "OPENSSL_MISSING",
            "message": f"openssl binary not found ({openssl_bin}); cannot perform TLS diagnostics",
        })

    if cert_path is not None:
        res_ci = cmd_cert_inspect(
            cert_path,
            hostname=hostname,
            warn_days=warn_days,
            crit_days=crit_days,
            openssl_bin=openssl_bin,
            timeout=timeout,
            now=now,
        )
        sections["cert_inspect"] = res_ci
        all_findings.extend(res_ci.get("findings", []))
        if res_ci.get("status") == "ERROR":
            has_error = True

        if key_path is not None:
            res_km = cmd_key_match(
                cert_path,
                key_path,
                openssl_bin=openssl_bin,
                timeout=timeout,
            )
            sections["key_match"] = res_km
            all_findings.extend(res_km.get("findings", []))
            if res_km.get("status") == "ERROR":
                has_error = True
    elif key_path is not None:
        raise ValidationError("--key in summary requires --cert")

    if dir_path is not None:
        res_sd = cmd_scan_dir(
            dir_path,
            warn_days=warn_days,
            crit_days=crit_days,
            max_files=max_files,
            openssl_bin=openssl_bin,
            timeout=timeout,
            now=now,
        )
        sections["scan_dir"] = res_sd
        all_findings.extend(res_sd.get("findings", []))
        if res_sd.get("status") == "ERROR":
            has_error = True

    if host is not None:
        res_ep = cmd_endpoint(
            host,
            port=port,
            sni=sni,
            ca_file=ca_file,
            warn_days=warn_days,
            crit_days=crit_days,
            openssl_bin=openssl_bin,
            timeout=timeout,
            now=now,
        )
        sections["endpoint"] = res_ep
        all_findings.extend(res_ep.get("findings", []))
        if res_ep.get("status") == "ERROR":
            has_error = True

    if renewal_dir is not None or not sections:
        res_rp = cmd_renewal_preflight(
            certbot_bin=certbot_bin,
            acme_sh_bin=acme_sh_bin,
            renewal_dir=renewal_dir,
            warn_days=warn_days,
            crit_days=crit_days,
            openssl_bin=openssl_bin,
            timeout=timeout,
            now=now,
        )
        sections["renewal_preflight"] = res_rp
        # Only propagate renewal findings into summary status if explicitly requested.
        if renewal_dir is not None:
            all_findings.extend(res_rp.get("findings", []))

    status = _overall_status(all_findings, has_error=has_error)
    return {
        "ok": status == "OK",
        "command": "summary",
        "status": status,
        "openssl": openssl_info,
        "sections": sections,
        "finding_count": len(all_findings),
        "findings": all_findings,
    }


# ---------------------------------------------------------------------------
# Human-readable formatter
# ---------------------------------------------------------------------------
def format_human(payload: Dict[str, Any]) -> str:
    lines: List[str] = []
    cmd = payload.get("command", "tls-diagnose")
    status = payload.get("status", "UNKNOWN")
    lines.append(f"[{status}] tls-cert-admin {cmd}")

    if payload.get("error"):
        lines.append(f"  error: {payload['error']}")

    if cmd == "cert-inspect" and payload.get("certificate"):
        c = payload["certificate"]
        lines.append(f"  path: {payload.get('path')} ({payload.get('format')}, certs={payload.get('bundle_cert_count')})")
        lines.append(f"  subject: {c.get('subject')}")
        lines.append(f"  issuer: {c.get('issuer')}")
        lines.append(f"  validity: {c.get('not_before')} -> {c.get('not_after')} (days_remaining={c.get('days_remaining')})")
        lines.append(
            f"  crypto: sig={c.get('signature_algorithm')} key={c.get('public_key_algorithm')}({c.get('public_key_bits')})"
        )
        dns_sans = c.get("sans", {}).get("dns", [])
        ip_sans = c.get("sans", {}).get("ip", [])
        lines.append(f"  sans: dns={len(dns_sans)} ip={len(ip_sans)}")
        if c.get("hostname_match"):
            hm = c["hostname_match"]
            lines.append(f"  hostname_match: {hm['hostname']} -> {hm['matched']} ({hm.get('matched_san')})")
    elif cmd == "chain-verify":
        lines.append(
            f"  path: {payload.get('path')} chain_length={payload.get('chain_length')} "
            f"order_ok={payload.get('order_ok')} verified={payload.get('verified')}"
        )
    elif cmd == "key-match":
        lines.append(f"  cert: {payload.get('cert_path')}")
        lines.append(f"  key: {payload.get('key_path')} (mode={payload.get('key_permissions', {}).get('mode_octal')})")
        lines.append(f"  match: {payload.get('match')} encrypted={payload.get('encrypted_key')}")
        lines.append(f"  cert_pubkey_sha256: {payload.get('cert_pubkey_sha256')}")
        lines.append(f"  key_pubkey_sha256: {payload.get('key_pubkey_sha256')}")
    elif cmd == "scan-dir":
        counts = payload.get("counts", {})
        lines.append(
            f"  directory: {payload.get('directory')} certs={counts.get('certificates_scanned', 0)} "
            f"keys={counts.get('keys_audited', 0)} expired={counts.get('expired', 0)} "
            f"not_yet_valid={counts.get('not_yet_valid', 0)} insecure_keys={counts.get('insecure_keys', 0)} "
            f"skipped_symlinks={counts.get('skipped_symlinks', 0)}"
        )
    elif cmd == "endpoint":
        lines.append(
            f"  target: {payload.get('host')}:{payload.get('port')} sni={payload.get('sni')} "
            f"protocol={payload.get('protocol')} cipher={payload.get('cipher')} "
            f"verify={payload.get('verify_return_code')} ({payload.get('verify_return_message')})"
        )
    elif cmd == "renewal-preflight":
        tools = payload.get("tools", {})
        lines.append(
            f"  tools: certbot={tools.get('certbot', {}).get('installed')} "
            f"acme.sh={tools.get('acme_sh', {}).get('installed')}"
        )
        lines.append(
            f"  renewal_dir: {payload.get('renewal_dir')} "
            f"(present={payload.get('renewal_dir_present')}, configs={len(payload.get('renewal_configs', []))})"
        )
    elif cmd == "summary":
        lines.append(f"  openssl: {payload.get('openssl', {}).get('version')}")
        lines.append(f"  sections: {', '.join(sorted(payload.get('sections', {}).keys()))}")

    findings = payload.get("findings") or []
    if findings:
        lines.append("  findings:")
        for f in findings:
            lines.append(f"    - [{f.get('severity')}] {f.get('code')}: {f.get('message')}")
    else:
        lines.append("  findings: none")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI Argument Parser (pre- and post-subcommand shared flags supported)
# ---------------------------------------------------------------------------
def _add_common_flags(parser: argparse.ArgumentParser, *, suppress_defaults: bool) -> None:
    d_json = argparse.SUPPRESS if suppress_defaults else False
    d_timeout = argparse.SUPPRESS if suppress_defaults else DEFAULT_TIMEOUT
    d_warn = argparse.SUPPRESS if suppress_defaults else DEFAULT_WARN_DAYS
    d_crit = argparse.SUPPRESS if suppress_defaults else DEFAULT_CRIT_DAYS
    d_openssl = argparse.SUPPRESS if suppress_defaults else "openssl"

    parser.add_argument("--json", action="store_true", default=d_json, help="Emit structured JSON output")
    parser.add_argument("--timeout", type=int, default=d_timeout, help=f"Subprocess timeout in seconds (default {DEFAULT_TIMEOUT})")
    parser.add_argument("--warn-days", type=int, default=d_warn, help=f"Expiry warning threshold in days (default {DEFAULT_WARN_DAYS})")
    parser.add_argument("--crit-days", type=int, default=d_crit, help=f"Expiry critical threshold in days (default {DEFAULT_CRIT_DAYS})")
    parser.add_argument("--openssl-bin", default=d_openssl, help="Path or name of openssl binary (default openssl)")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tls-inspect.sh",
        description="Read-only X.509/TLS certificate diagnostics and renewal preflight helper.",
    )
    _add_common_flags(parser, suppress_defaults=False)

    subparsers = parser.add_subparsers(dest="command", metavar="SUBCOMMAND")

    # cert-inspect
    p_ci = subparsers.add_parser("cert-inspect", help="Inspect a PEM or DER certificate")
    _add_common_flags(p_ci, suppress_defaults=True)
    p_ci.add_argument("--cert", required=True, help="Path to PEM or DER certificate file")
    p_ci.add_argument("--hostname", default=None, help="Verify SAN match for hostname or IP")

    # chain-verify
    p_cv = subparsers.add_parser("chain-verify", help="Verify full-chain ordering and CA trust")
    _add_common_flags(p_cv, suppress_defaults=True)
    p_cv.add_argument("--cert", required=True, help="Path to leaf or fullchain PEM file")
    p_cv.add_argument("--chain", default=None, help="Optional separate intermediate chain PEM file")
    p_cv.add_argument("--ca-file", default=None, help="Optional trusted CA bundle PEM file")
    p_cv.add_argument("--ca-dir", default=None, help="Optional trusted CA directory")
    p_cv.add_argument("--hostname", default=None, help="Optional hostname or IP to verify")

    # key-match
    p_km = subparsers.add_parser("key-match", help="Verify cert-to-key public-key match and key permissions")
    _add_common_flags(p_km, suppress_defaults=True)
    p_km.add_argument("--cert", required=True, help="Path to certificate file")
    p_km.add_argument("--key", required=True, help="Path to private key file (never printed)")

    # scan-dir
    p_sd = subparsers.add_parser("scan-dir", help="Symlink-safe directory scan of certificates and key permissions")
    _add_common_flags(p_sd, suppress_defaults=True)
    p_sd.add_argument("--dir", required=True, help="Directory to scan (symlinks rejected/skipped)")
    p_sd.add_argument("--max-files", type=int, default=DEFAULT_MAX_FILES, help=f"Max cert/key files to inspect (default {DEFAULT_MAX_FILES})")

    # endpoint
    p_ep = subparsers.add_parser("endpoint", help="Probe a live TLS endpoint for protocol, cipher, and chain health")
    _add_common_flags(p_ep, suppress_defaults=True)
    p_ep.add_argument("--host", required=True, help="Target hostname or IP address")
    p_ep.add_argument("--port", type=int, default=443, help="Target TCP port (default 443)")
    p_ep.add_argument("--sni", default=None, help="Explicit SNI servername (DNS hostname)")
    p_ep.add_argument("--ca-file", default=None, help="Optional CA bundle PEM for verification")

    # renewal-preflight
    p_rp = subparsers.add_parser("renewal-preflight", help="Read-only ACME (certbot/acme.sh) renewal preflight")
    _add_common_flags(p_rp, suppress_defaults=True)
    p_rp.add_argument("--certbot-bin", default="certbot", help="Path or name of certbot binary")
    p_rp.add_argument("--acme-sh-bin", default="acme.sh", help="Path or name of acme.sh binary")
    p_rp.add_argument("--renewal-dir", default=None, help="Certbot renewal config directory (default /etc/letsencrypt/renewal)")
    p_rp.add_argument("--cert", default=None, help="Optional certificate to check renewal readiness")
    p_rp.add_argument("--services", default=None, help="Comma-separated services for reload checklist (e.g. nginx,haproxy)")

    # summary
    p_sum = subparsers.add_parser("summary", help="Consolidated operational TLS summary")
    _add_common_flags(p_sum, suppress_defaults=True)
    p_sum.add_argument("--cert", default=None, help="Optional certificate to inspect")
    p_sum.add_argument("--key", default=None, help="Optional private key to match with --cert")
    p_sum.add_argument("--dir", default=None, help="Optional directory to scan")
    p_sum.add_argument("--host", default=None, help="Optional live TLS endpoint host")
    p_sum.add_argument("--port", type=int, default=443, help="Live TLS endpoint port (default 443)")
    p_sum.add_argument("--sni", default=None, help="Live TLS endpoint SNI")
    p_sum.add_argument("--ca-file", default=None, help="Optional CA bundle PEM for endpoint check")
    p_sum.add_argument("--hostname", default=None, help="Optional hostname to match against --cert")
    p_sum.add_argument("--renewal-dir", default=None, help="Optional Certbot renewal config directory")
    p_sum.add_argument("--max-files", type=int, default=DEFAULT_MAX_FILES, help=f"Max files for --dir scan (default {DEFAULT_MAX_FILES})")
    p_sum.add_argument("--certbot-bin", default="certbot", help="Path or name of certbot binary")
    p_sum.add_argument("--acme-sh-bin", default="acme.sh", help="Path or name of acme.sh binary")

    return parser


def _emit(payload: Dict[str, Any], as_json: bool) -> None:
    safe_payload = sanitize_payload(payload)
    if as_json:
        sys.stdout.write(json.dumps(safe_payload, indent=2, sort_keys=True) + "\n")
    else:
        sys.stdout.write(format_human(safe_payload) + "\n")


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    try:
        ns = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 2
        return code

    if not ns.command:
        parser.print_help(sys.stderr)
        return 2

    as_json = bool(getattr(ns, "json", False))
    try:
        if ns.command == "cert-inspect":
            payload = cmd_cert_inspect(
                ns.cert,
                hostname=ns.hostname,
                warn_days=ns.warn_days,
                crit_days=ns.crit_days,
                openssl_bin=ns.openssl_bin,
                timeout=ns.timeout,
            )
        elif ns.command == "chain-verify":
            payload = cmd_chain_verify(
                ns.cert,
                chain_path=ns.chain,
                ca_file=ns.ca_file,
                ca_dir=ns.ca_dir,
                hostname=ns.hostname,
                warn_days=ns.warn_days,
                crit_days=ns.crit_days,
                openssl_bin=ns.openssl_bin,
                timeout=ns.timeout,
            )
        elif ns.command == "key-match":
            payload = cmd_key_match(
                ns.cert,
                ns.key,
                openssl_bin=ns.openssl_bin,
                timeout=ns.timeout,
            )
        elif ns.command == "scan-dir":
            payload = cmd_scan_dir(
                ns.dir,
                warn_days=ns.warn_days,
                crit_days=ns.crit_days,
                max_files=ns.max_files,
                openssl_bin=ns.openssl_bin,
                timeout=ns.timeout,
            )
        elif ns.command == "endpoint":
            payload = cmd_endpoint(
                ns.host,
                port=ns.port,
                sni=ns.sni,
                ca_file=ns.ca_file,
                warn_days=ns.warn_days,
                crit_days=ns.crit_days,
                openssl_bin=ns.openssl_bin,
                timeout=ns.timeout,
            )
        elif ns.command == "renewal-preflight":
            payload = cmd_renewal_preflight(
                certbot_bin=ns.certbot_bin,
                acme_sh_bin=ns.acme_sh_bin,
                renewal_dir=ns.renewal_dir,
                cert_path=ns.cert,
                services=ns.services,
                warn_days=ns.warn_days,
                crit_days=ns.crit_days,
                openssl_bin=ns.openssl_bin,
                timeout=ns.timeout,
            )
        elif ns.command == "summary":
            payload = cmd_summary(
                cert_path=ns.cert,
                key_path=ns.key,
                dir_path=ns.dir,
                host=ns.host,
                port=ns.port,
                sni=ns.sni,
                ca_file=ns.ca_file,
                hostname=ns.hostname,
                renewal_dir=ns.renewal_dir,
                warn_days=ns.warn_days,
                crit_days=ns.crit_days,
                max_files=ns.max_files,
                openssl_bin=ns.openssl_bin,
                certbot_bin=ns.certbot_bin,
                acme_sh_bin=ns.acme_sh_bin,
                timeout=ns.timeout,
            )
        else:
            raise ValidationError(f"unknown subcommand: {ns.command}")
    except ValidationError as exc:
        err_payload = {
            "ok": False,
            "command": ns.command,
            "status": "ERROR",
            "error": str(exc),
            "findings": [],
        }
        _emit(err_payload, as_json)
        return 2

    _emit(payload, as_json)
    return _exit_code_for_status(payload.get("status", "ERROR"))


if __name__ == "__main__":
    sys.exit(main())
