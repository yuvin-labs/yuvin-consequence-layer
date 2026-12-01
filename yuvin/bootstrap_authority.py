"""Private authority for authenticating installation bootstrap and reopen.

State-root files are untrusted recovery evidence.  The authority record lives
outside the state root, is bound to its opaque no-follow identity and first
generation, and signs the control records stored inside the root.  Windows
uses current-user DPAPI protection.  Other platforms fall back to a private
0600 record in a 0700 directory; that fallback protects against copied or
fabricated state roots, but not malicious code already running as the same OS
user.
"""
from __future__ import annotations

import base64
import ctypes
import hashlib
import hmac
import json
import os
import secrets
import stat
from ctypes import wintypes
from pathlib import Path
from typing import Any


BOOTSTRAP_AUTHORITY_SCHEMA_VERSION = "yuvin.bootstrap_authority.v1"
BOOTSTRAP_AUTHORITY_GENERATION = 1
_AUTHORITY_DIRECTORY = ".yuvin-bootstrap-authority"
_DPAPI_ENTROPY = b"yuvin.bootstrap_authority.v1"


class BootstrapAuthorityError(RuntimeError):
    """Raised when private bootstrap authority is absent or invalid."""


class BootstrapAuthorityStore:
    def __init__(self, state_root: str | Path) -> None:
        self.state_root = Path(state_root).expanduser()
        self.authority_root = self.state_root.parent / _AUTHORITY_DIRECTORY
        lexical = os.path.normcase(os.path.abspath(os.fspath(self.state_root))).replace("\\", "/")
        self.record_id = "sha256:" + hashlib.sha256(lexical.encode("utf-8")).hexdigest()
        self.record_path = self.authority_root / f"{self.record_id.removeprefix('sha256:')}.json"

    def issue(
        self,
        *,
        installation_id: str,
        state_root_identity_hash: str,
        generation: int,
        created_at_utc: str,
        created_by_release: str,
    ) -> str:
        if _bounded_int(generation) != BOOTSTRAP_AUTHORITY_GENERATION:
            raise BootstrapAuthorityError("bootstrap authority generation is invalid")
        credential = secrets.token_bytes(32)
        protection_kind, protected = _protect_credential(credential)
        record: dict[str, Any] = {
            "schema_version": BOOTSTRAP_AUTHORITY_SCHEMA_VERSION,
            "record_id": self.record_id,
            "installation_id": str(installation_id),
            "state_root_identity_hash": str(state_root_identity_hash),
            "generation": int(generation),
            "created_at_utc": str(created_at_utc),
            "created_by_release": str(created_by_release),
            "protection_kind": protection_kind,
            "protected_credential": base64.b64encode(protected).decode("ascii"),
            "credential_hash": _sha256_bytes(credential),
        }
        record["record_proof"] = _hmac_payload(credential, _record_proof_payload(record))
        self._write_private_record(record)
        return self.record_id

    def issue_or_recover(
        self,
        *,
        installation_id: str,
        state_root_identity_hash: str,
        generation: int,
        created_at_utc: str,
        created_by_release: str,
    ) -> str:
        """Issue once, or authenticate the exact record from an interrupted claim."""

        try:
            return self.issue(
                installation_id=installation_id,
                state_root_identity_hash=state_root_identity_hash,
                generation=generation,
                created_at_utc=created_at_utc,
                created_by_release=created_by_release,
            )
        except BootstrapAuthorityError as exc:
            if "already exists" not in str(exc):
                raise
        record, _credential = self._validated_record(
            expected_installation_id=str(installation_id),
            expected_root_identity_hash=str(state_root_identity_hash),
            expected_generation=_bounded_int(generation),
        )
        if record.get("created_at_utc") != str(created_at_utc):
            raise BootstrapAuthorityError("bootstrap authority creation mismatch")
        if record.get("created_by_release") != str(created_by_release):
            raise BootstrapAuthorityError("bootstrap authority release mismatch")
        return self.record_id

    def sign(self, payload: dict[str, Any]) -> str:
        record, credential = self._validated_record(
            expected_installation_id=str(payload.get("installation_id") or ""),
            expected_root_identity_hash=str(payload.get("state_root_identity_hash") or ""),
            expected_generation=_bounded_int(payload.get("authority_generation")),
        )
        if payload.get("bootstrap_authority_record_id") != record["record_id"]:
            raise BootstrapAuthorityError("bootstrap authority record mismatch")
        return _hmac_payload(credential, payload)

    def validate(
        self,
        payload: dict[str, Any],
        *,
        proof_key: str,
        expected_root_identity_hash: str,
        expected_generation: int = BOOTSTRAP_AUTHORITY_GENERATION,
    ) -> None:
        proof = str(payload.get(proof_key) or "")
        unsigned = {key: value for key, value in payload.items() if key != proof_key}
        record, credential = self._validated_record(
            expected_installation_id=str(payload.get("installation_id") or ""),
            expected_root_identity_hash=expected_root_identity_hash,
            expected_generation=expected_generation,
        )
        if payload.get("bootstrap_authority_record_id") != record["record_id"]:
            raise BootstrapAuthorityError("bootstrap authority record mismatch")
        expected = _hmac_payload(credential, unsigned)
        if not proof or not hmac.compare_digest(proof, expected):
            raise BootstrapAuthorityError("bootstrap authority proof mismatch")

    def _validated_record(
        self,
        *,
        expected_installation_id: str,
        expected_root_identity_hash: str,
        expected_generation: int,
    ) -> tuple[dict[str, Any], bytes]:
        record = self._read_private_record()
        if not isinstance(record, dict) or record.get("schema_version") != BOOTSTRAP_AUTHORITY_SCHEMA_VERSION:
            raise BootstrapAuthorityError("bootstrap authority schema mismatch")
        if record.get("record_id") != self.record_id:
            raise BootstrapAuthorityError("bootstrap authority record mismatch")
        if record.get("installation_id") != expected_installation_id:
            raise BootstrapAuthorityError("bootstrap authority installation mismatch")
        if record.get("state_root_identity_hash") != expected_root_identity_hash:
            raise BootstrapAuthorityError("bootstrap authority root identity mismatch")
        if _bounded_int(record.get("generation")) != _bounded_int(expected_generation):
            raise BootstrapAuthorityError("bootstrap authority generation mismatch")
        try:
            protected = base64.b64decode(str(record["protected_credential"]), validate=True)
            credential = _unprotect_credential(str(record.get("protection_kind") or ""), protected)
        except Exception as exc:
            raise BootstrapAuthorityError("bootstrap authority credential is unavailable") from exc
        if not hmac.compare_digest(str(record.get("credential_hash") or ""), _sha256_bytes(credential)):
            raise BootstrapAuthorityError("bootstrap authority credential mismatch")
        expected_proof = _hmac_payload(credential, _record_proof_payload(record))
        if not hmac.compare_digest(str(record.get("record_proof") or ""), expected_proof):
            raise BootstrapAuthorityError("bootstrap authority integrity mismatch")
        return record, credential

    def _write_private_record(self, payload: dict[str, Any]) -> None:
        require_private = payload.get("protection_kind") == "private_file"
        self._prepare_authority_root(require_private=require_private)
        try:
            encoded = (
                json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n"
            ).encode("utf-8")
            decoded = json.loads(encoded)
        except Exception as exc:
            raise BootstrapAuthorityError("bootstrap authority record is invalid") from exc
        if not encoded or len(encoded) > 65536 or decoded != payload:
            raise BootstrapAuthorityError("bootstrap authority record is invalid")
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | int(getattr(os, "O_BINARY", 0))
        flags |= int(getattr(os, "O_NOFOLLOW", 0))
        fd: int | None = None
        body_failed = False
        try:
            try:
                fd = os.open(os.fspath(self.record_path), flags, 0o600)
            except FileExistsError as exc:
                raise BootstrapAuthorityError(
                    "bootstrap authority record already exists"
                ) from exc
            opened = os.fstat(fd)
            _validate_open_record(opened, require_private=False)
            if require_private:
                _harden_open_file(fd, self.record_path)
            self._validate_open_final_descriptor(
                fd,
                self.record_path,
                require_private=require_private,
                expected_stat=opened,
            )
            view = memoryview(encoded)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError("short authority record write")
                view = view[written:]
            os.fsync(fd)
        except BootstrapAuthorityError:
            body_failed = True
            raise
        except Exception as exc:
            body_failed = True
            raise BootstrapAuthorityError("bootstrap authority record could not be secured") from exc
        finally:
            if fd is not None:
                try:
                    os.close(fd)
                except Exception as exc:
                    if not body_failed:
                        raise BootstrapAuthorityError(
                            "bootstrap authority record could not be closed"
                        ) from exc

    def _validate_open_final_descriptor(
        self,
        fd: int,
        path: Path,
        *,
        require_private: bool,
        expected_stat: os.stat_result,
    ) -> os.stat_result:
        opened = os.fstat(fd)
        _validate_open_record(
            opened,
            require_private=require_private,
            expected_stat=expected_stat,
        )
        _validate_path(
            path,
            expect_directory=False,
            require_private=require_private,
            expected_stat=opened,
        )
        return opened

    def _prepare_authority_root(self, *, require_private: bool) -> None:
        try:
            os.mkdir(self.authority_root, 0o700)
        except FileExistsError:
            pass
        except OSError as exc:
            raise BootstrapAuthorityError("bootstrap authority directory is unavailable") from exc
        _validate_path(
            self.authority_root,
            expect_directory=True,
            require_private=False,
        )
        if require_private:
            try:
                os.chmod(self.authority_root, 0o700)
            except OSError as exc:
                raise BootstrapAuthorityError(
                    "bootstrap authority directory privacy is unavailable"
                ) from exc
            _validate_path(
                self.authority_root,
                expect_directory=True,
                require_private=True,
            )

    def _read_private_record(self) -> dict[str, Any]:
        require_private = os.name != "nt"
        self._prepare_authority_root(require_private=require_private)
        observed = _validate_path(
            self.record_path,
            expect_directory=False,
            require_private=require_private,
        )
        flags = os.O_RDONLY | int(getattr(os, "O_BINARY", 0))
        flags |= int(getattr(os, "O_NOFOLLOW", 0))
        fd: int | None = None
        try:
            fd = os.open(os.fspath(self.record_path), flags)
            _validate_open_record(
                os.fstat(fd),
                require_private=require_private,
                expected_stat=observed,
            )
            chunks: list[bytes] = []
            size = 0
            while True:
                chunk = os.read(fd, 8192)
                if not chunk:
                    break
                size += len(chunk)
                if size > 65536:
                    raise BootstrapAuthorityError("bootstrap authority record is invalid")
                chunks.append(chunk)
            payload = json.loads(b"".join(chunks).decode("utf-8"))
        except BootstrapAuthorityError:
            raise
        except Exception as exc:
            raise BootstrapAuthorityError("bootstrap authority is unavailable") from exc
        finally:
            if fd is not None:
                os.close(fd)
        if not isinstance(payload, dict):
            raise BootstrapAuthorityError("bootstrap authority schema mismatch")
        return payload


def _bounded_int(value: Any) -> int:
    if type(value) is not int:
        raise BootstrapAuthorityError("bootstrap authority integer field is invalid")
    return value


def _is_link_or_reparse(value: os.stat_result) -> bool:
    if stat.S_ISLNK(value.st_mode):
        return True
    attributes = int(getattr(value, "st_file_attributes", 0) or 0)
    reparse = int(getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0) or 0)
    return bool(reparse and attributes & reparse)


def _same_file_identity(left: os.stat_result, right: os.stat_result) -> bool:
    left_device = int(getattr(left, "st_dev", 0) or 0)
    left_inode = int(getattr(left, "st_ino", 0) or 0)
    right_device = int(getattr(right, "st_dev", 0) or 0)
    right_inode = int(getattr(right, "st_ino", 0) or 0)
    return bool(left_device or left_inode) and (left_device, left_inode) == (
        right_device,
        right_inode,
    )


def _validate_private_ownership_and_mode(value: os.stat_result) -> None:
    if hasattr(os, "geteuid"):
        owner = int(getattr(value, "st_uid", -1))
        if owner != int(os.geteuid()):
            raise BootstrapAuthorityError("bootstrap authority ownership is invalid")
    if stat.S_IMODE(value.st_mode) & 0o077:
        raise BootstrapAuthorityError("bootstrap authority permissions are invalid")


def _validate_open_record(
    value: os.stat_result,
    *,
    require_private: bool,
    expected_stat: os.stat_result | None = None,
) -> None:
    if not stat.S_ISREG(value.st_mode) or _is_link_or_reparse(value):
        raise BootstrapAuthorityError("bootstrap authority record type is invalid")
    if expected_stat is not None and not _same_file_identity(value, expected_stat):
        raise BootstrapAuthorityError("bootstrap authority record identity changed")
    if require_private:
        _validate_private_ownership_and_mode(value)


def _validate_path(
    path: Path,
    *,
    expect_directory: bool,
    require_private: bool,
    expected_stat: os.stat_result | None = None,
) -> os.stat_result:
    try:
        observed = path.lstat()
    except Exception as exc:
        raise BootstrapAuthorityError("bootstrap authority path is unavailable") from exc
    expected_type = stat.S_ISDIR if expect_directory else stat.S_ISREG
    if not expected_type(observed.st_mode) or _is_link_or_reparse(observed):
        raise BootstrapAuthorityError("bootstrap authority path type is invalid")
    if expected_stat is not None and not _same_file_identity(observed, expected_stat):
        raise BootstrapAuthorityError("bootstrap authority path identity changed")
    if require_private:
        _validate_private_ownership_and_mode(observed)
    return observed


def _harden_open_file(fd: int, path: Path) -> None:
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        else:
            os.chmod(path, 0o600)
    except OSError as exc:
        raise BootstrapAuthorityError(
            "bootstrap authority record privacy is unavailable"
        ) from exc


def _record_proof_payload(record: dict[str, Any]) -> dict[str, Any]:
    return {
        key: value
        for key, value in record.items()
        if key not in {"protected_credential", "record_proof"}
    }


def _sha256_bytes(value: bytes) -> str:
    return "sha256:" + hashlib.sha256(value).hexdigest()


def _hmac_payload(credential: bytes, payload: dict[str, Any]) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return "hmac-sha256:" + hmac.new(credential, encoded, hashlib.sha256).hexdigest()


class _DataBlob(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]


def _blob(value: bytes) -> tuple[_DataBlob, Any]:
    buffer = ctypes.create_string_buffer(value)
    return _DataBlob(len(value), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_ubyte))), buffer


def _protect_credential(credential: bytes) -> tuple[str, bytes]:
    if os.name != "nt":
        return "private_file", credential
    source, source_buffer = _blob(credential)
    entropy, entropy_buffer = _blob(_DPAPI_ENTROPY)
    output = _DataBlob()
    crypt32 = ctypes.windll.crypt32
    if not crypt32.CryptProtectData(
        ctypes.byref(source),
        None,
        ctypes.byref(entropy),
        None,
        None,
        0x1,
        ctypes.byref(output),
    ):
        raise BootstrapAuthorityError("bootstrap authority protection failed")
    try:
        return "windows_dpapi_current_user", ctypes.string_at(output.pbData, output.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(output.pbData)
        del source_buffer, entropy_buffer


def _unprotect_credential(protection_kind: str, protected: bytes) -> bytes:
    if protection_kind == "private_file" and os.name != "nt":
        return protected
    if protection_kind != "windows_dpapi_current_user" or os.name != "nt":
        raise BootstrapAuthorityError("bootstrap authority protection is unsupported")
    source, source_buffer = _blob(protected)
    entropy, entropy_buffer = _blob(_DPAPI_ENTROPY)
    output = _DataBlob()
    crypt32 = ctypes.windll.crypt32
    if not crypt32.CryptUnprotectData(
        ctypes.byref(source),
        None,
        ctypes.byref(entropy),
        None,
        None,
        0x1,
        ctypes.byref(output),
    ):
        raise BootstrapAuthorityError("bootstrap authority unprotection failed")
    try:
        return ctypes.string_at(output.pbData, output.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(output.pbData)
        del source_buffer, entropy_buffer


__all__ = [
    "BOOTSTRAP_AUTHORITY_GENERATION",
    "BOOTSTRAP_AUTHORITY_SCHEMA_VERSION",
    "BootstrapAuthorityError",
    "BootstrapAuthorityStore",
]
