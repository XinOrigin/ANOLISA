"""Key file I/O, XDG path resolution, and passphrase management."""

import errno
import getpass
import hashlib
import os
import stat
from pathlib import Path

from agent_sec_cli.skill_ledger.errors import (
    KeyAlreadyExistsError,
    KeyNotFoundError,
)
from agent_sec_cli.skill_ledger.paths import get_data_dir

# ---------------------------------------------------------------------------
# Key file paths (data dir resolved via paths.get_data_dir)
# ---------------------------------------------------------------------------


def key_enc_path() -> Path:
    """Path to the encrypted private key file."""
    return get_data_dir() / "key.enc"


def key_pub_path() -> Path:
    """Path to the public key file."""
    return get_data_dir() / "key.pub"


def keyring_dir() -> Path:
    """Path to the trusted public key ring directory."""
    return get_data_dir() / "keyring"


# ---------------------------------------------------------------------------
# Safe regular-file helpers
# ---------------------------------------------------------------------------

_MAX_KEY_FILE_BYTES = 4096


def _is_regular_file(path: Path) -> bool:
    """Return ``True`` if *path* is an existing regular file (no symlink)."""
    try:
        return stat.S_ISREG(path.lstat().st_mode)
    except OSError:
        return False


def _ensure_dir_no_symlink(directory: Path, mode: int) -> None:
    """Create *directory* if missing and reject non-directory/symlink paths."""
    try:
        info = directory.lstat()
    except FileNotFoundError:
        directory.mkdir(parents=True, exist_ok=True, mode=mode)
        info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode):
        err = errno.ELOOP if stat.S_ISLNK(info.st_mode) else errno.ENOTDIR
        raise OSError(err, f"Not a directory: {directory}", str(directory))


def _write_file_atomic(
    path: Path,
    data: bytes,
    mode: int,
    *,
    dir_mode: int = 0o700,
) -> Path:
    """Atomically write *data* to *path* with explicit permissions.

    Ensures the parent directory exists, refuses to overwrite an existing
    symlink or non-regular file, creates a unique temp file with *mode*,
    enforces *mode* via ``os.fchmod`` (immune to ``umask``), and replaces
    *path* atomically.
    """
    _ensure_dir_no_symlink(path.parent, dir_mode)

    try:
        existing = path.lstat()
    except FileNotFoundError:
        existing = None
    if existing is not None and not stat.S_ISREG(existing.st_mode):
        err = errno.ELOOP if stat.S_ISLNK(existing.st_mode) else errno.EINVAL
        raise OSError(
            err,
            f"Refusing to overwrite non-regular file: {path}",
            str(path),
        )

    tmp_name = f".{path.name}.{os.getpid()}.{os.urandom(8).hex()}.tmp"
    tmp_path = path.parent / tmp_name
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    flags |= getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_CLOEXEC", 0)

    fd = os.open(tmp_path, flags, mode)
    try:
        try:
            os.fchmod(fd, mode)
            view = memoryview(data)
            while view:
                written = os.write(fd, view)
                view = view[written:]
        finally:
            os.close(fd)
        os.replace(tmp_path, path)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    return path


def _read_regular_file(path: Path, max_bytes: int = _MAX_KEY_FILE_BYTES) -> bytes:
    """Read *path* strictly as a regular file without following symlinks."""
    flags = os.O_RDONLY
    flags |= getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NONBLOCK", 0)

    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(
                errno.EINVAL,
                f"Not a regular file: {path}",
                str(path),
            )
        if st.st_size > max_bytes:
            raise OSError(
                errno.EFBIG,
                f"Key file exceeds {max_bytes} bytes: {path}",
                str(path),
            )
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, max_bytes - total + 1)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise OSError(
                    errno.EFBIG,
                    f"Key file exceeds {max_bytes} bytes: {path}",
                    str(path),
                )
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


# ---------------------------------------------------------------------------
# Key existence checks
# ---------------------------------------------------------------------------


def keys_exist() -> bool:
    """Return ``True`` if both ``key.enc`` and ``key.pub`` exist."""
    return _is_regular_file(key_enc_path()) and _is_regular_file(key_pub_path())


def ensure_keys_not_exist(force: bool = False) -> None:
    """Raise :class:`KeyAlreadyExistsError` unless *force* is ``True``."""
    if keys_exist() and not force:
        raise KeyAlreadyExistsError(str(key_enc_path()))


# ---------------------------------------------------------------------------
# Key file read/write
# ---------------------------------------------------------------------------


def write_key_enc(data: bytes) -> Path:
    """Write encrypted private key bytes atomically with mode 0600."""
    return _write_file_atomic(key_enc_path(), data, 0o600)


def read_key_enc() -> bytes:
    """Read encrypted private key bytes."""
    path = key_enc_path()
    try:
        return _read_regular_file(path)
    except FileNotFoundError as exc:
        raise KeyNotFoundError(str(path)) from exc


def write_key_pub(data: bytes) -> Path:
    """Write public key bytes atomically with mode 0644."""
    return _write_file_atomic(key_pub_path(), data, 0o644)


def read_key_pub() -> bytes:
    """Read public key bytes."""
    path = key_pub_path()
    try:
        return _read_regular_file(path)
    except FileNotFoundError as exc:
        raise KeyNotFoundError(str(path)) from exc


def archive_current_public_key() -> Path | None:
    """Copy the current ``key.pub`` into the keyring directory.

    The archived file is named ``<sha256-fingerprint>.pub`` so that
    :func:`load_keyring_public_keys` can find it during signature
    verification after a key rotation (``init --force-keys``).

    Returns the keyring path written, or ``None`` if no public key exists
    to archive.
    """
    pub = key_pub_path()
    try:
        raw_public = _read_regular_file(pub)
    except FileNotFoundError:
        return None

    fp_hex = hashlib.sha256(raw_public).hexdigest()
    kdir = keyring_dir()
    _ensure_dir_no_symlink(kdir, 0o700)

    dest = kdir / f"{fp_hex}.pub"
    try:
        if _read_regular_file(dest) == raw_public:
            return dest  # already archived (idempotent)
    except OSError:
        pass

    return _write_file_atomic(dest, raw_public, 0o644)


def load_keyring_public_keys() -> list[bytes]:
    """Load all regular ``*.pub`` files from the keyring directory.

    Skips directories, symlinks, FIFOs, and unreadable entries.  Returns
    an empty list if the keyring directory does not exist.
    """
    kdir = keyring_dir()
    try:
        if not stat.S_ISDIR(kdir.lstat().st_mode):
            return []
        entries = sorted(kdir.glob("*.pub"))
    except OSError:
        return []

    keys: list[bytes] = []
    for pub_file in entries:
        if not _is_regular_file(pub_file):
            continue
        try:
            keys.append(_read_regular_file(pub_file))
        except OSError:
            continue
    return keys


# ---------------------------------------------------------------------------
# Passphrase management
# ---------------------------------------------------------------------------

_cached_passphrase: str | None = None


def get_passphrase(
    prompt: str = "Enter passphrase for skill-ledger signing key: ",
) -> str:
    """Obtain the passphrase, trying env var first, then interactive prompt.

    The passphrase is cached in-process for the session lifetime (like ssh-agent).
    """
    global _cached_passphrase  # noqa: PLW0603

    if _cached_passphrase is not None:
        return _cached_passphrase

    # Try environment variable (for CI / non-interactive).
    # Use ``is not None`` so that an explicit empty string (e.g.
    # SKILL_LEDGER_PASSPHRASE="") is accepted as a valid value instead
    # of falling through to the interactive prompt.
    env_pass = os.environ.get("SKILL_LEDGER_PASSPHRASE")
    if env_pass is not None:
        _cached_passphrase = env_pass
        return _cached_passphrase

    # Interactive prompt
    _cached_passphrase = getpass.getpass(prompt)
    return _cached_passphrase


def clear_passphrase_cache() -> None:
    """Clear the cached passphrase (e.g. after failed decryption)."""
    global _cached_passphrase  # noqa: PLW0603
    _cached_passphrase = None
