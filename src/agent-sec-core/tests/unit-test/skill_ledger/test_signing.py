"""Unit tests for skill-ledger signing key I/O and Ed25519 verification."""

import base64
import errno
import os
import stat
import string
import tempfile
import threading
import unittest
from collections.abc import Callable
from pathlib import Path
from typing import Any
from unittest.mock import patch

from agent_sec_cli.skill_ledger.errors import (
    KeyNotFoundError,
    PassphraseError,
    SignatureInvalidError,
)
from agent_sec_cli.skill_ledger.signing import ed25519, key_manager
from agent_sec_cli.skill_ledger.signing.ed25519 import (
    NativeEd25519Backend,
    compute_fingerprint,
)

_B64_ALPHABET = string.ascii_uppercase + string.ascii_lowercase + "0123456789+/"


def _run_bounded(func: Callable[[], Any], *, timeout: float = 2.0) -> Any:
    """Run *func* in a daemon thread and fail loudly if it blocks."""
    result: list[object] = []
    errors: list[BaseException] = []

    def worker() -> None:
        try:
            result.append(func())
        except BaseException as exc:
            errors.append(exc)

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    thread.join(timeout)
    if thread.is_alive():
        raise TimeoutError(f"Operation hung for >{timeout}s (possible FIFO)")
    if errors:
        raise errors[0]
    return result[0] if result else None


class _IsolatedSigningTestCase(unittest.TestCase):
    """Base class isolating XDG_DATA_HOME and passphrase cache per test."""

    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self._tmpdir.name)
        self.data_home = self.root / "xdg-data"
        env = {"XDG_DATA_HOME": str(self.data_home)}
        self._env_patch = patch.dict(os.environ, env, clear=False)
        self._env_patch.start()
        os.environ.pop("SKILL_LEDGER_PASSPHRASE", None)
        key_manager.clear_passphrase_cache()

    def tearDown(self) -> None:
        key_manager.clear_passphrase_cache()
        self._env_patch.stop()
        self._tmpdir.cleanup()

    def _assert_oserror(
        self,
        op: Callable[[], Any],
        *,
        err_no: int | None = None,
        no_knf: bool = False,
    ) -> None:
        with self.assertRaises(OSError) as err:
            op()
        if no_knf:
            self.assertNotIsInstance(err.exception, KeyNotFoundError)
        if err_no is not None:
            self.assertEqual(err.exception.errno, err_no)


class TestKeyManagerSecurity(_IsolatedSigningTestCase):
    """Atomic permissions, symlink/FIFO refusal, and resilient keyring I/O."""

    def test_write_key_enc_atomic_0600_under_zero_umask(self) -> None:
        real_open = os.open
        seen_tmp_modes: list[tuple[int, int]] = []

        def tracking_open(path, flags, mode=0o777, *args, **kwargs):
            fd = real_open(path, flags, mode, *args, **kwargs)
            if str(path).endswith(".tmp"):
                actual = stat.S_IMODE(os.fstat(fd).st_mode)
                seen_tmp_modes.append((mode, actual))
            return fd

        old_umask = os.umask(0o000)
        try:
            with patch.object(os, "open", side_effect=tracking_open):
                enc_path = key_manager.write_key_enc(b"secret-private-key")
        finally:
            os.umask(old_umask)

        self.assertEqual(seen_tmp_modes, [(0o600, 0o600)])
        self.assertEqual(stat.S_IMODE(enc_path.lstat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(enc_path.parent.lstat().st_mode) & 0o777, 0o700)
        self.assertEqual(key_manager.read_key_enc(), b"secret-private-key")
        self.assertEqual([p.name for p in enc_path.parent.iterdir()], ["key.enc"])

    def test_write_key_pub_and_archive_enforce_0644(self) -> None:
        old_umask = os.umask(0o077)
        try:
            pub_path = key_manager.write_key_pub(b"P" * 32)
            archived = key_manager.archive_current_public_key()
            archived_again = key_manager.archive_current_public_key()
        finally:
            os.umask(old_umask)

        self.assertIsNotNone(archived)
        self.assertEqual(archived, archived_again)
        self.assertEqual(stat.S_IMODE(pub_path.lstat().st_mode), 0o644)
        self.assertEqual(stat.S_IMODE(archived.lstat().st_mode), 0o644)
        self.assertEqual(key_manager.read_key_pub(), b"P" * 32)

    def test_atomic_write_cleans_up_temp_file_on_replace_failure(self) -> None:
        enc_path = key_manager.write_key_enc(b"original-secret")
        with patch.object(os, "replace", side_effect=OSError("replace failed")):
            with self.assertRaises(OSError):
                key_manager.write_key_enc(b"replacement-secret")

        self.assertEqual(key_manager.read_key_enc(), b"original-secret")
        self.assertEqual([p.name for p in enc_path.parent.iterdir()], ["key.enc"])

    def test_missing_keys_and_empty_keyring_behavior(self) -> None:
        self.assertFalse(key_manager.keys_exist())
        for op in (key_manager.read_key_enc, key_manager.read_key_pub):
            with self.assertRaises(KeyNotFoundError):
                op()
        self.assertIsNone(key_manager.archive_current_public_key())
        self.assertEqual(key_manager.load_keyring_public_keys(), [])

    def test_symlinks_and_non_dir_refused_for_keys_and_keyring(self) -> None:
        outside = self.root / "outside-target"
        outside.write_bytes(b"do-not-touch")
        enc_path = key_manager.key_enc_path()
        pub_path = key_manager.key_pub_path()
        enc_path.parent.mkdir(parents=True)

        os.symlink(outside, enc_path)
        key_manager.write_key_pub(b"A" * 32)
        self.assertFalse(key_manager.keys_exist())
        self._assert_oserror(key_manager.read_key_enc, no_knf=True)
        self._assert_oserror(lambda: key_manager.write_key_enc(b"overwrite"))

        enc_path.unlink()
        key_manager.write_key_enc(b"B" * 32)
        pub_path.unlink()
        os.symlink(outside, pub_path)
        self.assertFalse(key_manager.keys_exist())
        self._assert_oserror(key_manager.read_key_pub, no_knf=True)
        self._assert_oserror(lambda: key_manager.write_key_pub(b"overwrite"))
        self._assert_oserror(key_manager.archive_current_public_key)

        pub_path.unlink()
        key_manager.write_key_pub(b"C" * 32)
        outside_dir = self.root / "outside-dir"
        outside_dir.mkdir()
        kdir = key_manager.keyring_dir()
        for setup in (
            lambda: os.symlink(outside_dir, kdir),
            lambda: kdir.write_bytes(b"not-a-dir"),
        ):
            kdir.unlink(missing_ok=True)
            setup()
            self.assertEqual(key_manager.load_keyring_public_keys(), [])
            self._assert_oserror(key_manager.archive_current_public_key)

        kdir.unlink()
        kdir.mkdir()
        fp_hex = compute_fingerprint(b"C" * 32).removeprefix("sha256:")
        os.symlink(outside, kdir / f"{fp_hex}.pub")
        self._assert_oserror(key_manager.archive_current_public_key)
        self.assertEqual(outside.read_bytes(), b"do-not-touch")

    @unittest.skipUnless(hasattr(os, "mkfifo"), "requires POSIX mkfifo")
    def test_fifo_refused_without_hanging(self) -> None:
        enc_path = key_manager.key_enc_path()
        pub_path = key_manager.key_pub_path()
        enc_path.parent.mkdir(parents=True)
        os.mkfifo(enc_path)
        os.mkfifo(pub_path)

        self.assertFalse(key_manager.keys_exist())
        for action in (
            key_manager.read_key_enc,
            lambda: key_manager.write_key_enc(b"secret"),
            key_manager.read_key_pub,
            lambda: key_manager.write_key_pub(b"public"),
            key_manager.archive_current_public_key,
        ):
            with self.assertRaises(OSError):
                _run_bounded(action)

    def test_load_keyring_skips_dir_symlink_fifo_and_unreadable(self) -> None:
        kdir = key_manager.keyring_dir()
        kdir.mkdir(parents=True)
        valid_bytes = b"V" * 32
        (kdir / "01-valid.pub").write_bytes(valid_bytes)
        (kdir / "02-bad.pub").mkdir()
        outside = self.root / "ring-outside.pub"
        outside.write_bytes(b"L" * 32)
        os.symlink(outside, kdir / "03-link.pub")
        os.symlink(self.root / "missing.pub", kdir / "04-dangling.pub")
        if hasattr(os, "mkfifo"):
            os.mkfifo(kdir / "05-fifo.pub")
        unreadable = kdir / "06-unreadable.pub"
        unreadable.write_bytes(b"U" * 32)
        real_read = key_manager._read_regular_file

        def flaky_read(path: Path) -> bytes:
            if path == unreadable:
                raise PermissionError("denied")
            return real_read(path)

        with patch.object(key_manager, "_read_regular_file", side_effect=flaky_read):
            loaded = _run_bounded(key_manager.load_keyring_public_keys)
        self.assertEqual(loaded, [valid_bytes])

    def test_ensure_dir_no_symlink_rechecks_after_mkdir(self) -> None:
        outside_dir = self.root / "outside-race-dir"
        outside_dir.mkdir()
        target = self.root / "race-dir"
        real_mkdir = Path.mkdir

        def racing_mkdir(
            path_self: Path,
            mode: int = 0o777,
            parents: bool = False,
            exist_ok: bool = False,
        ) -> None:
            if path_self == target:
                os.symlink(outside_dir, target)
                return
            real_mkdir(path_self, mode=mode, parents=parents, exist_ok=exist_ok)

        with patch.object(Path, "mkdir", new=racing_mkdir):
            with self.assertRaises(OSError) as err:
                key_manager._ensure_dir_no_symlink(target, 0o700)
        self.assertEqual(err.exception.errno, errno.ELOOP)

    def test_oversized_key_files_rejected_and_skipped_in_keyring(self) -> None:
        oversized = b"X" * (key_manager._MAX_KEY_FILE_BYTES + 1)
        exact_limit = b"Y" * key_manager._MAX_KEY_FILE_BYTES
        key_manager.write_key_enc(exact_limit)
        self.assertEqual(key_manager.read_key_enc(), exact_limit)

        key_manager.write_key_enc(oversized)
        key_manager.write_key_pub(oversized)
        for op in (
            key_manager.read_key_enc,
            key_manager.read_key_pub,
            key_manager.archive_current_public_key,
        ):
            self._assert_oserror(op, err_no=errno.EFBIG)

        real_fstat = os.fstat

        def zero_size_fstat(fd: int) -> os.stat_result:
            vals = list(real_fstat(fd))
            vals[stat.ST_SIZE] = 0
            return os.stat_result(vals)

        with patch.object(os, "fstat", side_effect=zero_size_fstat):
            self._assert_oserror(key_manager.read_key_pub, err_no=errno.EFBIG)

        kdir = key_manager.keyring_dir()
        kdir.mkdir(parents=True, exist_ok=True)
        valid_bytes = b"V" * 32
        (kdir / "01-valid.pub").write_bytes(valid_bytes)
        (kdir / "02-oversized.pub").write_bytes(oversized)
        self.assertEqual(key_manager.load_keyring_public_keys(), [valid_bytes])

    def test_archive_heals_corrupted_existing_keyring_entry(self) -> None:
        raw_pub = b"H" * 32
        key_manager.write_key_pub(raw_pub)
        archived = key_manager.archive_current_public_key()
        self.assertIsNotNone(archived)

        big = b"Z" * (key_manager._MAX_KEY_FILE_BYTES + 1)
        for bad in (b"corrupted-content", big):
            archived.write_bytes(bad)
            self.assertEqual(key_manager.archive_current_public_key(), archived)
            self.assertEqual(archived.read_bytes(), raw_pub)
            self.assertEqual(stat.S_IMODE(archived.lstat().st_mode), 0o644)

        outside = self.root / "outside-matching.pub"
        outside.write_bytes(raw_pub)
        archived.unlink()
        os.symlink(outside, archived)
        self._assert_oserror(key_manager.archive_current_public_key)
        self.assertTrue(archived.is_symlink())


class TestNativeEd25519Security(_IsolatedSigningTestCase):
    """Canonical base64, keyring fallback, corrupt keys, and rotation cache."""

    def test_verify_rejects_non_canonical_and_malformed_base64(self) -> None:
        backend = NativeEd25519Backend()
        backend.generate_keys()
        payload = b"sha256:manifest-digest"
        sig_b64, fp = backend.sign(payload)

        self.assertTrue(backend.verify(payload, sig_b64, fp))
        with self.assertRaises(SignatureInvalidError):
            backend.verify(b"wrong-payload", sig_b64, fp)
        with self.assertRaises(SignatureInvalidError):
            backend.verify(payload, sig_b64, "sha256:" + "0" * 64)

        pad_idx = _B64_ALPHABET.index(sig_b64[85])
        non_canonical = sig_b64[:85] + _B64_ALPHABET[pad_idx + 1] + sig_b64[86:]
        self.assertEqual(
            base64.b64decode(non_canonical, validate=True),
            base64.b64decode(sig_b64, validate=True),
        )
        self.assertNotEqual(non_canonical, sig_b64)

        bad_inputs: list[object] = [
            f"!!!{sig_b64}$$$",
            f" {sig_b64}\n",
            sig_b64[:-1] + "é",
            base64.b64encode(b"too-short").decode("ascii"),
            non_canonical,
            None,
            b"raw-bytes",
            12345,
        ]
        for bad_sig in bad_inputs:
            with self.subTest(bad_sig=bad_sig):
                with self.assertRaises(SignatureInvalidError):
                    backend.verify(payload, bad_sig, fp)

    def test_verify_missing_primary_falls_back_to_keyring(self) -> None:
        signer = NativeEd25519Backend()
        signer.generate_keys()
        payload = b"sha256:archived-payload"
        sig_b64, fp = signer.sign(payload)
        archived = key_manager.archive_current_public_key()
        self.assertIsNotNone(archived)
        key_manager.key_pub_path().unlink()

        verifier = NativeEd25519Backend()
        self.assertTrue(verifier.verify(payload, sig_b64, fp))
        with self.assertRaises(SignatureInvalidError):
            verifier.verify(b"tampered", sig_b64, fp)
        with self.assertRaises(KeyNotFoundError):
            verifier.verify(payload, sig_b64, "sha256:" + "0" * 64)

        archived.unlink()
        with self.assertRaises(KeyNotFoundError):
            verifier.verify(payload, sig_b64, fp)

    def test_verify_unreadable_primary_falls_back_to_keyring(self) -> None:
        signer = NativeEd25519Backend()
        signer.generate_keys()
        payload = b"sha256:unreadable-primary-payload"
        sig_b64, fp = signer.sign(payload)
        bad_fp = "sha256:" + "0" * 64
        archived = key_manager.archive_current_public_key()
        self.assertIsNotNone(archived)
        archived_bytes = archived.read_bytes()
        pub_path = key_manager.key_pub_path()
        outside = self.root / "outside-key.pub"
        outside.write_bytes(b"O" * 32)
        oversized = b"X" * (key_manager._MAX_KEY_FILE_BYTES + 1)

        def call_verify(ver: NativeEd25519Backend, tfp: str, bound: bool) -> bool:
            if not bound:
                return ver.verify(payload, sig_b64, tfp)
            return bool(_run_bounded(lambda: ver.verify(payload, sig_b64, tfp)))

        cases: list[tuple[Callable[[], Any], bool, int | None]] = [
            (lambda: os.symlink(outside, pub_path), False, None),
            (lambda: pub_path.write_bytes(oversized), False, errno.EFBIG),
        ]
        if hasattr(os, "mkfifo"):
            cases.insert(1, (lambda: os.mkfifo(pub_path), True, None))

        for setup, bound, err_no in cases:
            archived.write_bytes(archived_bytes)
            pub_path.unlink()
            setup()
            ver = NativeEd25519Backend()
            self.assertTrue(call_verify(ver, fp, bound))
            with self.assertRaises(SignatureInvalidError) as unmatched:
                call_verify(ver, bad_fp, bound)
            self.assertIsInstance(unmatched.exception.__cause__, OSError)
            archived.unlink()
            with self.assertRaises(SignatureInvalidError) as no_ring:
                call_verify(ver, fp, bound)
            cause = no_ring.exception.__cause__
            self.assertIsInstance(cause, OSError)
            if err_no is not None:
                self.assertEqual(cause.errno, err_no)

    def test_verify_wraps_corrupt_pubkeys_and_skips_junk(self) -> None:
        signer = NativeEd25519Backend()
        signer.generate_keys()
        payload = b"sha256:corrupt-pub-check"
        sig_b64, valid_fp = signer.sign(payload)
        key_manager.archive_current_public_key()
        kdir = key_manager.keyring_dir()
        (kdir / "bad.pub").mkdir()
        os.symlink(self.root / "missing.pub", kdir / "broken.pub")
        corrupt_primary = b"corrupt-primary"
        key_manager.write_key_pub(corrupt_primary)
        verifier = NativeEd25519Backend()
        with self.assertRaises(SignatureInvalidError):
            verifier.verify(payload, sig_b64, compute_fingerprint(corrupt_primary))
        self.assertTrue(verifier.verify(payload, sig_b64, valid_fp))
        corrupt_ring = b"corrupt-ring"
        (kdir / "corrupt.pub").write_bytes(corrupt_ring)
        with self.assertRaises(SignatureInvalidError):
            verifier.verify(payload, sig_b64, compute_fingerprint(corrupt_ring))

    def test_corrupt_private_key_length_raises_passphrase_error(self) -> None:
        valid_blob = ed25519._encrypt_private_key(b"K" * 32, "right-pass")
        bad_len_blob = ed25519._encrypt_private_key(b"x" * 40, "secret")
        for blob, passphrase in (
            (valid_blob, "wrong-pass"),
            (b"x" * 75, "secret"),
            (bad_len_blob, "secret"),
        ):
            with self.assertRaises(PassphraseError):
                ed25519._decrypt_private_key(blob, passphrase)

        key_manager.write_key_enc(b"short-corrupt")
        key_manager.write_key_pub(b"P" * 32)
        with self.assertRaises(PassphraseError):
            NativeEd25519Backend().sign(b"data")

        env = {"SKILL_LEDGER_PASSPHRASE": "secret"}
        key_manager.write_key_enc(bad_len_blob)
        with patch.dict(os.environ, env), self.assertRaises(PassphraseError):
            NativeEd25519Backend().sign(b"data")
        self.assertIsNone(key_manager._cached_passphrase)

        key_manager.write_key_enc(b"E" * 76)
        with (
            patch.dict(os.environ, env),
            patch.object(ed25519, "_decrypt_private_key", return_value=b"bad-seed"),
            self.assertRaises(PassphraseError),
        ):
            NativeEd25519Backend().sign(b"data")
        self.assertIsNone(key_manager._cached_passphrase)

    def test_generate_keys_invalidates_stale_passphrase_cache(self) -> None:
        NativeEd25519Backend().generate_keys(passphrase="old-pass")
        payload = b"sha256:before-rotation"
        with patch.dict(os.environ, {"SKILL_LEDGER_PASSPHRASE": "old-pass"}):
            old_sig, old_fp = NativeEd25519Backend().sign(payload)
            self.assertEqual(key_manager.get_passphrase(), "old-pass")
        self.assertEqual(key_manager._cached_passphrase, "old-pass")
        key_manager.archive_current_public_key()
        NativeEd25519Backend().generate_keys(passphrase="new-pass")
        self.assertIsNone(key_manager._cached_passphrase)
        with patch.dict(os.environ, {"SKILL_LEDGER_PASSPHRASE": "new-pass"}):
            new_sig, new_fp = NativeEd25519Backend().sign(b"after-rotation")
        verifier = NativeEd25519Backend()
        self.assertNotEqual(old_fp, new_fp)
        self.assertTrue(verifier.verify(payload, old_sig, old_fp))
        self.assertTrue(verifier.verify(b"after-rotation", new_sig, new_fp))


if __name__ == "__main__":
    unittest.main()
