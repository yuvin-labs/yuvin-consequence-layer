"""Read-only legacy backup and strict canonical action-state import.

The source side of this boundary is deliberately copy-only. Migration never
reinterprets legacy state in place: it validates terminal canonical v2 action
chains and writes those chains into a fresh Yuvin installation.
"""
from __future__ import annotations

import base64
import binascii
import ctypes
import hashlib
import io
import json
import os
import re
import secrets
import sqlite3
import stat
import tempfile
from collections import Counter
from dataclasses import dataclass, fields
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, TypedDict

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from nacl.bindings import crypto_box_SEALBYTES
from nacl.public import PrivateKey, PublicKey, SealedBox

from yuvin.installation_store import InstallationProfileStore
from yuvin.kernel.action_lifecycle import (
    ACTION_LIFECYCLE_V2_SCHEMA_VERSION,
    ALLOWED_ACTION_TRANSITIONS_V2,
    TERMINAL_ACTION_STATES,
    ActionIdentity,
    ActionState,
    ArtifactRef,
    TransitionEvidence,
    validate_action_transition_v2,
)
from yuvin.state_root_classifier import classify_state_root
from yuvin.state_root_markers import MIGRATION_PROVENANCE_MARKER

if os.name == "nt":
    import ctypes
    import msvcrt
    from ctypes import wintypes


BACKUP_MANIFEST_SCHEMA_VERSION = "yuvin.state_backup_manifest.v1"
BACKUP_RECEIPT_SCHEMA_VERSION = "yuvin.state_backup_receipt.v1"
SEALED_BACKUP_SCHEMA_VERSION = "yuvin.state_backup.v2"
SEALED_BACKUP_INDEX_SCHEMA_VERSION = "yuvin.state_backup_index.v2"
SEALED_BACKUP_RECEIPT_SCHEMA_VERSION = "yuvin.state_backup_receipt.v2"
MIGRATION_RECEIPT_SCHEMA_VERSION = "yuvin.canonical_state_migration_receipt.v1"
BACKUP_MANIFEST_FILE_NAME = "manifest.json"
BACKUP_COMPLETE_MARKER_FILE_NAME = "complete.json"
BACKUP_PAYLOAD_DIRECTORY_NAME = "payloads"
MIGRATION_RECEIPT_RELATIVE_PATH = Path("receipts") / "state_migration_receipt.json"
_ACTION_DB_RELATIVE_PATH = "action_state.sqlite3"
_HASH_PATTERN = re.compile(r"^sha256:[0-9a-f]{64}$")
_IDENTIFIER_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_COMMAND_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_READ_CHUNK_SIZE = 1024 * 1024
_MAX_MANIFEST_BYTES = 16 * 1024 * 1024
_MAX_MANIFEST_FILES = 100_000
_MAX_CANONICAL_DATABASE_BYTES = 1024 * 1024 * 1024
_MIGRATION_PROVENANCE_FILE_NAME = MIGRATION_PROVENANCE_MARKER
_MIGRATION_PROVENANCE_BYTES = 32

_WIN_GENERIC_READ = 0x80000000
_WIN_GENERIC_WRITE = 0x40000000
_WIN_DELETE = 0x00010000
_WIN_FILE_SHARE_READ = 0x00000001
_WIN_FILE_SHARE_WRITE = 0x00000002
_WIN_CREATE_NEW = 1
_WIN_OPEN_EXISTING = 3
_WIN_FILE_ATTRIBUTE_NORMAL = 0x00000080
_WIN_FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
_WIN_FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
_WIN_FILE_DISPOSITION_INFO_CLASS = 4
_SEALED_STAGE_MAGIC = b"YUVIN-STAGE-AESGCM-V1\x00"
_SEALED_STAGE_NONCE_BYTES = 12
_SEALED_STAGE_TAG_BYTES = 16
_SEALED_PAYLOAD_NONCE_BYTES = 12
# Sealed v2 uses one-shot AES-GCM for each independently authenticated payload.
# Keep that allocation bounded well below the legacy canonical database ceiling,
# and keep total attacker-controlled ciphertext work finite across the bundle.
_MAX_SEALED_PAYLOAD_PLAINTEXT_BYTES = 256 * 1024 * 1024
_MAX_SEALED_PAYLOAD_CIPHERTEXT_BYTES = (
    _MAX_SEALED_PAYLOAD_PLAINTEXT_BYTES
    + _SEALED_PAYLOAD_NONCE_BYTES
    + _SEALED_STAGE_TAG_BYTES
)
_MAX_SEALED_INDEX_CIPHERTEXT_BYTES = (
    _MAX_MANIFEST_BYTES
    + _SEALED_PAYLOAD_NONCE_BYTES
    + _SEALED_STAGE_TAG_BYTES
)
_MAX_SEALED_BUNDLE_CIPHERTEXT_BYTES = 1024 * 1024 * 1024
_X25519_PUBLIC_KEY_BYTES = 32
_OUTER_MANIFEST_KEYS = frozenset(
    {
        "schema_version",
        "command_id",
        "created_at_utc",
        "recipient_public_key_fingerprint",
        "wrapped_content_key",
        "payloads",
        "encrypted_index_payload_id",
        "source_mutation_count",
    }
)
_OUTER_PAYLOAD_KEYS = frozenset(
    {"payload_id", "ciphertext_sha256", "ciphertext_byte_count"}
)
_SEALED_INDEX_KEYS = frozenset(
    {
        "schema_version",
        "command_id",
        "source_observation_hash",
        "files",
        "source_mutation_count",
    }
)
_SEALED_INDEX_FILE_KEYS = frozenset(
    {"relative_path", "plaintext_sha256", "plaintext_byte_count", "payload_id"}
)
_PAYLOAD_ID_PATTERN = re.compile(r"^[0-9a-f]{32}$")


class YuvinStateMigrationError(RuntimeError):
    """Bounded, secret-free failure at the state migration boundary."""

    def __init__(self, reason_code: str) -> None:
        self.reason_code = str(reason_code or "state_migration_failed")
        super().__init__(self.reason_code)


class YuvinLegacyStateMigrationRequired(RuntimeError):
    reason_code = "state_migration_required"

    def __init__(self, *, observation_hash: str, classification: str) -> None:
        super().__init__(f"state_migration_required:{classification}:{observation_hash}")
        self.observation_hash = observation_hash
        self.classification = classification


class YuvinStateBackupReceiptV1(TypedDict):
    schema_version: str
    command_id: str
    observation_hash: str
    created_at_utc: str
    file_count: int
    total_bytes: int
    file_hashes: list[str]
    manifest_file_name: str
    source_mutation_count: int
    secret_values: str


class YuvinStateBackupReceiptV2(TypedDict):
    schema_version: str
    command_id: str
    created_at_utc: str
    recipient_public_key_fingerprint: str
    file_count: int
    ciphertext_payload_count: int
    ciphertext_total_bytes: int
    manifest_sha256: str
    manifest_file_name: str
    complete_marker_file_name: str
    source_mutation_count: int
    complete_export: bool
    secret_values: str


@dataclass(frozen=True)
class _SealedPayload:
    payload_id: str
    ciphertext: bytes
    ciphertext_sha256: str


@dataclass(frozen=True)
class _SealedExportResourceProjection:
    index_plaintext_bytes: int
    ciphertext_total_bytes: int


class YuvinCanonicalStateMigrationReceiptV1(TypedDict):
    schema_version: str
    bundle_schema_version: str
    recipient_public_key_fingerprint: str
    command_id: str
    export_observation_hash: str
    export_manifest_hash: str
    created_at_utc: str
    imported_action_count: int
    rejected_record_count: int
    rejected_record_digest: str
    target_action_state_hash: str
    target_provenance_hash: str
    source_mutation_count: int
    governance_claim_status: str
    complete_import: bool
    secret_values: str


_SEALED_BACKUP_RECEIPT_KEYS = frozenset(YuvinStateBackupReceiptV2.__annotations__)
_MIGRATION_RECEIPT_KEYS = frozenset(YuvinCanonicalStateMigrationReceiptV1.__annotations__)
_MANIFEST_KEYS = frozenset(
    {
        "schema_version",
        "command_id",
        "observation_hash",
        "created_at_utc",
        "files",
        "source_mutation_count",
    }
)
_MANIFEST_FILE_KEYS = frozenset({"relative_path", "sha256", "byte_count"})
_TABLE_COLUMNS: dict[str, tuple[str, ...]] = {
    "action_records_v2": (
        "tenant_id", "action_id", "identity_json", "state", "state_version",
        "last_transition_id", "created_at", "updated_at", "schema_version",
    ),
    "action_creation_commands_v2": (
        "tenant_id", "command_id", "action_id", "command_fingerprint",
        "event_id", "receipt_id", "created_at",
    ),
    "action_transitions_v2": (
        "tenant_id", "transition_id", "action_id", "from_state", "to_state",
        "expected_state_version", "state_version", "command_id",
        "command_actor_principal_id", "reason_code", "evidence_refs_json",
        "event_id", "receipt_id", "created_at", "schema_version",
    ),
}
_IDENTITY_KEYS = frozenset(item.name for item in fields(ActionIdentity))
_ARTIFACT_KEYS = frozenset(item.name for item in fields(ArtifactRef))


_TARGET_SCHEMA = """
CREATE TABLE action_records_v2 (
    tenant_id TEXT NOT NULL, action_id TEXT NOT NULL, identity_json TEXT NOT NULL,
    state TEXT NOT NULL, state_version INTEGER NOT NULL CHECK (state_version > 0),
    last_transition_id TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL, schema_version TEXT NOT NULL,
    PRIMARY KEY (tenant_id, action_id), UNIQUE (tenant_id, action_id, state_version)
);
CREATE TABLE action_creation_commands_v2 (
    tenant_id TEXT NOT NULL, command_id TEXT NOT NULL, action_id TEXT NOT NULL,
    command_fingerprint TEXT NOT NULL, event_id TEXT NOT NULL,
    receipt_id TEXT NOT NULL, created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, command_id),
    FOREIGN KEY (tenant_id, action_id) REFERENCES action_records_v2(tenant_id, action_id)
);
CREATE TABLE action_transitions_v2 (
    tenant_id TEXT NOT NULL, transition_id TEXT NOT NULL, action_id TEXT NOT NULL,
    from_state TEXT NOT NULL, to_state TEXT NOT NULL,
    expected_state_version INTEGER NOT NULL CHECK (expected_state_version > 0),
    state_version INTEGER NOT NULL CHECK (state_version > 1), command_id TEXT NOT NULL,
    command_actor_principal_id TEXT NOT NULL, reason_code TEXT NOT NULL,
    evidence_refs_json TEXT NOT NULL, event_id TEXT NOT NULL, receipt_id TEXT NOT NULL,
    created_at TEXT NOT NULL, schema_version TEXT NOT NULL,
    PRIMARY KEY (tenant_id, transition_id), UNIQUE (tenant_id, action_id, state_version),
    UNIQUE (tenant_id, command_id),
    FOREIGN KEY (tenant_id, action_id) REFERENCES action_records_v2(tenant_id, action_id)
);
"""


class _OwnedStage:
    """An unpublished tree owned through exact handles/descriptors.

    Every named file contains only authenticated AES-GCM ciphertext until the
    directory rename publishes the tree.  Windows additionally arms opened
    files for delete-on-close while POSIX keeps directory authority through
    descriptors.  Failure disposal only closes owned descriptors; it never
    deletes a final component by name.  A failed publication may therefore
    leave an inert ciphertext tombstone, but never recoverable plaintext or a
    foreign-entry deletion window.
    """

    _DISPOSITION_RETRIES = 8

    def __init__(self, root: Path, *, probe_directory_rename: bool = True) -> None:
        self.root = root
        self._seal_key = secrets.token_bytes(32)
        self._plaintext_file_facts: dict[str, tuple[str, int]] = {}
        self._file_fds: list[int] = []
        self._file_fds_by_path: dict[Path, int] = {}
        self._directory_paths: set[Path] = {root}
        self._directory_handles: list[int] = []
        self._posix_parent_fd: int | None = None
        self._posix_directory_fds: dict[Path, int] = {}
        self._file_delete_armed: dict[int, bool] = {}
        try:
            probe_nonce = secrets.token_bytes(_SEALED_STAGE_NONCE_BYTES)
            probe = Cipher(
                algorithms.AES(self._seal_key),
                modes.GCM(probe_nonce),
            ).encryptor()
            probe.finalize()
        except Exception as exc:
            raise YuvinStateMigrationError(
                "secure_stage_publication_unsupported"
            ) from exc
        if os.name == "nt":
            self._directory_handles.append(_win_open_owned_directory(root))
            probe_fd: int | None = None
            try:
                probe_fd = _win_create_owned_file(root / ".yuvin-disposal-probe")
                _win_mark_fd_delete(probe_fd)
            except Exception as exc:
                if probe_fd is not None:
                    _close_fd_bounded(probe_fd)
                cleanup_error: Exception | None = None
                try:
                    self.dispose()
                except Exception as disposal_exc:
                    cleanup_error = disposal_exc
                    for handle in reversed(self._directory_handles):
                        _win_close_handle(handle)
                    self._directory_handles.clear()
                raise YuvinStateMigrationError("secure_stage_disposal_unavailable") from (
                    cleanup_error or exc
                )
            _close_fd_bounded(probe_fd)
            for handle in reversed(self._directory_handles):
                _win_close_handle(handle)
            self._directory_handles.clear()
            if probe_directory_rename:
                rename_probe = root.with_name(
                    f".{root.name}.rename-probe-{secrets.token_hex(12)}"
                )
                try:
                    os.rename(root, rename_probe)
                    os.rename(rename_probe, root)
                except Exception as exc:
                    raise YuvinStateMigrationError(
                        "secure_stage_publication_unsupported"
                    ) from exc
            self._directory_handles.append(_win_open_owned_directory(root))
            return

        directory_flags = os.O_RDONLY | int(getattr(os, "O_DIRECTORY", 0))
        directory_flags |= int(getattr(os, "O_NOFOLLOW", 0))
        try:
            parent_fd = os.open(root.parent, directory_flags)
            root_fd = os.open(root.name, directory_flags, dir_fd=parent_fd)
            if _stat_identity(os.fstat(root_fd)) != _path_identity(root):
                raise OSError("stage root identity changed")
            self._posix_parent_fd = parent_fd
            self._posix_directory_fds[root] = root_fd
        except Exception as exc:
            self._close_posix_descriptors()
            raise YuvinStateMigrationError("secure_stage_disposal_unavailable") from exc
        if probe_directory_rename:
            rename_probe = f".{root.name}.rename-probe-{secrets.token_hex(12)}"
            try:
                _posix_rename_noreplace(
                    parent_fd,
                    root.name,
                    parent_fd,
                    rename_probe,
                )
                _posix_rename_noreplace(
                    parent_fd,
                    rename_probe,
                    parent_fd,
                    root.name,
                )
            except Exception as exc:
                self._close_posix_descriptors()
                raise YuvinStateMigrationError(
                    "secure_stage_publication_unsupported"
                ) from exc
        try:
            os.fsync(root_fd)
            os.fsync(parent_fd)
        except Exception as exc:
            self._close_posix_descriptors()
            raise YuvinStateMigrationError("secure_stage_disposal_unavailable") from exc

    def _ensure_directory(self, directory: Path) -> None:
        relative = directory.relative_to(self.root)
        current = self.root
        for part in relative.parts:
            parent = current
            current = current / part
            if current in self._directory_paths:
                continue
            if os.name == "nt":
                current.mkdir()
                self._directory_handles.append(_win_open_owned_directory(current))
            else:
                parent_fd = self._posix_directory_fds[parent]
                os.mkdir(part, 0o700, dir_fd=parent_fd)
                flags = os.O_RDONLY | int(getattr(os, "O_DIRECTORY", 0))
                flags |= int(getattr(os, "O_NOFOLLOW", 0))
                child_fd = os.open(part, flags, dir_fd=parent_fd)
                self._posix_directory_fds[current] = child_fd
            self._directory_paths.add(current)

    def create_file(self, path: Path) -> int:
        self._ensure_directory(path.parent)
        if os.name == "nt":
            fd = _win_create_owned_file(path)
            try:
                _win_set_fd_delete(fd, enabled=True)
            except Exception as exc:
                _close_fd_bounded(fd)
                raise YuvinStateMigrationError("secure_stage_disposal_unavailable") from exc
            self._file_delete_armed[fd] = True
        else:
            flags = os.O_RDWR | os.O_CREAT | os.O_EXCL
            flags |= int(getattr(os, "O_NOFOLLOW", 0))
            fd = os.open(
                path.name,
                flags,
                0o600,
                dir_fd=self._posix_directory_fds[path.parent],
            )
        self._file_fds.append(fd)
        self._file_fds_by_path[path] = fd
        return fd

    def copy_regular_file(self, source: Path, destination: Path) -> None:
        source_fd = _open_regular_readonly(source)
        destination_fd = self.create_file(destination)
        digest = hashlib.sha256()
        byte_count = 0
        nonce = secrets.token_bytes(_SEALED_STAGE_NONCE_BYTES)
        encryptor = Cipher(
            algorithms.AES(self._seal_key),
            modes.GCM(nonce),
        ).encryptor()
        try:
            _write_all(destination_fd, _SEALED_STAGE_MAGIC + nonce)
            while True:
                chunk = os.read(source_fd, _READ_CHUNK_SIZE)
                if not chunk:
                    break
                digest.update(chunk)
                byte_count += len(chunk)
                _write_all(destination_fd, encryptor.update(chunk))
            _write_all(destination_fd, encryptor.finalize())
            _write_all(destination_fd, encryptor.tag)
            os.fsync(destination_fd)
            relative = destination.relative_to(self.root).as_posix()
            self._plaintext_file_facts[relative] = (
                f"sha256:{digest.hexdigest()}",
                byte_count,
            )
        except OSError as exc:
            raise YuvinStateMigrationError("export_copy_failed") from exc
        finally:
            _close_fd_bounded(source_fd)

    def write_bytes(self, path: Path, encoded: bytes) -> None:
        fd = self.create_file(path)
        try:
            nonce = secrets.token_bytes(_SEALED_STAGE_NONCE_BYTES)
            encryptor = Cipher(
                algorithms.AES(self._seal_key),
                modes.GCM(nonce),
            ).encryptor()
            ciphertext = encryptor.update(encoded) + encryptor.finalize()
            _write_all(fd, _SEALED_STAGE_MAGIC + nonce + ciphertext + encryptor.tag)
            os.fsync(fd)
            self._plaintext_file_facts[path.relative_to(self.root).as_posix()] = (
                _sha256_bytes(encoded),
                len(encoded),
            )
        except OSError as exc:
            raise YuvinStateMigrationError("durable_receipt_write_failed") from exc

    def write_json(self, path: Path, payload: Any) -> None:
        encoded = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")
        self.write_bytes(path, encoded)

    def hash_file(self, path: Path) -> tuple[str, int]:
        try:
            return self._plaintext_file_facts[path.relative_to(self.root).as_posix()]
        except KeyError as exc:
            raise YuvinStateMigrationError("secure_stage_payload_invalid") from exc

    def _authenticate_sealed_descriptor(self, fd: int) -> int:
        try:
            opened = os.fstat(fd)
            if not stat.S_ISREG(opened.st_mode) or _is_link_or_reparse(opened):
                raise YuvinStateMigrationError("secure_stage_payload_invalid")
            os.lseek(fd, 0, os.SEEK_SET)
            prefix = os.read(
                fd,
                len(_SEALED_STAGE_MAGIC) + _SEALED_STAGE_NONCE_BYTES,
            )
            if not prefix.startswith(_SEALED_STAGE_MAGIC) or len(prefix) != (
                len(_SEALED_STAGE_MAGIC) + _SEALED_STAGE_NONCE_BYTES
            ):
                raise YuvinStateMigrationError("secure_stage_payload_invalid")
            nonce = prefix[len(_SEALED_STAGE_MAGIC) :]
            size = int(os.fstat(fd).st_size)
            ciphertext_size = (
                size
                - len(_SEALED_STAGE_MAGIC)
                - _SEALED_STAGE_NONCE_BYTES
                - _SEALED_STAGE_TAG_BYTES
            )
            if ciphertext_size < 0:
                raise YuvinStateMigrationError("secure_stage_payload_invalid")
            os.lseek(fd, size - _SEALED_STAGE_TAG_BYTES, os.SEEK_SET)
            tag = os.read(fd, _SEALED_STAGE_TAG_BYTES)
            if len(tag) != _SEALED_STAGE_TAG_BYTES:
                raise YuvinStateMigrationError("secure_stage_payload_invalid")
            decryptor = Cipher(
                algorithms.AES(self._seal_key),
                modes.GCM(nonce, tag),
            ).decryptor()
            os.lseek(
                fd,
                len(_SEALED_STAGE_MAGIC) + _SEALED_STAGE_NONCE_BYTES,
                os.SEEK_SET,
            )
            remaining = ciphertext_size
            while remaining:
                chunk = os.read(fd, min(_READ_CHUNK_SIZE, remaining))
                if not chunk:
                    raise YuvinStateMigrationError("secure_stage_payload_invalid")
                remaining -= len(chunk)
                decryptor.update(chunk)
            decryptor.finalize()
            return ciphertext_size
        except YuvinStateMigrationError:
            raise
        except Exception as exc:
            raise YuvinStateMigrationError("secure_stage_payload_invalid") from exc

    def _materialize_sealed_file(
        self,
        path: Path,
        *,
        expected: tuple[str, int],
    ) -> None:
        writer_flags = os.O_RDWR | int(getattr(os, "O_BINARY", 0))
        writer_flags |= int(getattr(os, "O_NOFOLLOW", 0))
        fd = os.open(os.fspath(path), writer_flags)
        try:
            plaintext_size = self._authenticate_sealed_descriptor(fd)
            if plaintext_size != expected[1]:
                raise YuvinStateMigrationError("secure_stage_payload_invalid")
            os.lseek(fd, 0, os.SEEK_SET)
            prefix = os.read(
                fd,
                len(_SEALED_STAGE_MAGIC) + _SEALED_STAGE_NONCE_BYTES,
            )
            nonce = prefix[len(_SEALED_STAGE_MAGIC) :]
            size = int(os.fstat(fd).st_size)
            os.lseek(fd, size - _SEALED_STAGE_TAG_BYTES, os.SEEK_SET)
            tag = os.read(fd, _SEALED_STAGE_TAG_BYTES)
            decryptor = Cipher(
                algorithms.AES(self._seal_key),
                modes.GCM(nonce, tag),
            ).decryptor()
            read_offset = len(_SEALED_STAGE_MAGIC) + _SEALED_STAGE_NONCE_BYTES
            write_offset = 0
            remaining = plaintext_size
            digest = hashlib.sha256()
            while remaining:
                os.lseek(fd, read_offset, os.SEEK_SET)
                chunk = os.read(fd, min(_READ_CHUNK_SIZE, remaining))
                if not chunk:
                    raise YuvinStateMigrationError("secure_stage_payload_invalid")
                read_offset += len(chunk)
                remaining -= len(chunk)
                plaintext = decryptor.update(chunk)
                digest.update(plaintext)
                os.lseek(fd, write_offset, os.SEEK_SET)
                _write_all(fd, plaintext)
                write_offset += len(plaintext)
            tail = decryptor.finalize()
            digest.update(tail)
            os.lseek(fd, write_offset, os.SEEK_SET)
            _write_all(fd, tail)
            if f"sha256:{digest.hexdigest()}" != expected[0]:
                raise YuvinStateMigrationError("secure_stage_payload_invalid")
            os.ftruncate(fd, plaintext_size)
            os.fsync(fd)
        except YuvinStateMigrationError:
            raise
        except Exception as exc:
            raise YuvinStateMigrationError("secure_stage_materialization_failed") from exc
        finally:
            _close_fd_bounded(fd)

    def materialize_published_payload(self) -> None:
        for relative_path, expected in sorted(self._plaintext_file_facts.items()):
            path = self.root.joinpath(*PurePosixPath(relative_path).parts)
            self._materialize_sealed_file(path, expected=expected)
            if _hash_regular_file(path) != expected:
                raise YuvinStateMigrationError("secure_stage_materialization_failed")

    def _set_windows_disposition(
        self,
        fd: int,
        *,
        enabled: bool,
        attempts: int | None = None,
    ) -> None:
        last_error: Exception | None = None
        for _attempt in range(attempts or self._DISPOSITION_RETRIES):
            try:
                _win_set_fd_delete(fd, enabled=enabled)
                self._file_delete_armed[fd] = enabled
                return
            except Exception as exc:
                last_error = exc
        assert last_error is not None
        raise last_error

    def _arm_all_windows_files(self) -> None:
        failures: list[Exception] = []
        for fd in self._file_fds:
            try:
                self._set_windows_disposition(fd, enabled=True)
            except Exception as exc:
                failures.append(exc)
        if failures:
            raise YuvinStateMigrationError("secure_stage_disposal_failed") from failures[0]

    def close_for_publish(self) -> None:
        if os.name != "nt":
            try:
                for fd in self._posix_directory_fds.values():
                    os.fsync(fd)
            except OSError as exc:
                raise YuvinStateMigrationError(
                    "secure_stage_publish_unavailable"
                ) from exc
            return
        try:
            for fd in self._file_fds:
                self._set_windows_disposition(fd, enabled=False, attempts=1)
        except Exception as exc:
            self._arm_all_windows_files()
            raise YuvinStateMigrationError("secure_stage_publish_unavailable") from exc
        for fd in reversed(self._file_fds):
            _close_fd_bounded(fd)
        self._file_fds.clear()
        self._file_fds_by_path.clear()
        self._file_delete_armed.clear()
        for handle in reversed(self._directory_handles):
            _win_close_handle(handle)
        self._directory_handles.clear()

    def publish(self, target: Path) -> None:
        self.close_for_publish()
        if os.name == "nt":
            os.rename(self.root, target)
            self.root = target
            self.materialize_published_payload()
            return
        if target.parent != self.root.parent or self._posix_parent_fd is None:
            raise YuvinStateMigrationError("secure_stage_publish_unavailable")
        _posix_rename_noreplace(
            self._posix_parent_fd,
            self.root.name,
            self._posix_parent_fd,
            target.name,
        )
        self.root = target
        self.materialize_published_payload()
        for fd in reversed(self._file_fds):
            _close_fd_bounded(fd)
        self._file_fds.clear()
        self._file_fds_by_path.clear()
        self._close_posix_descriptors()

    def dispose(self) -> None:
        if os.name == "nt":
            self._arm_all_windows_files()
            for fd in reversed(self._file_fds):
                _close_fd_bounded(fd)
            self._file_fds.clear()
            self._file_fds_by_path.clear()
            self._file_delete_armed.clear()
            for handle in reversed(self._directory_handles):
                last_error: Exception | None = None
                for _attempt in range(self._DISPOSITION_RETRIES):
                    try:
                        _win_mark_handle_delete(handle)
                        last_error = None
                        break
                    except Exception as exc:
                        last_error = exc
                if last_error is not None:
                    raise YuvinStateMigrationError("secure_stage_disposal_failed") from last_error
                _win_close_handle(handle)
            self._directory_handles.clear()
            return

        for fd in reversed(self._file_fds):
            _close_fd_bounded(fd)
        self._file_fds.clear()
        self._file_fds_by_path.clear()
        self._close_posix_descriptors()

    def _close_posix_descriptors(self) -> None:
        for fd in reversed(list(self._posix_directory_fds.values())):
            _close_fd_bounded(fd)
        self._posix_directory_fds.clear()
        if self._posix_parent_fd is not None:
            _close_fd_bounded(self._posix_parent_fd)
            self._posix_parent_fd = None


class _CiphertextStage(_OwnedStage):
    """Identity-held incomplete final bundle containing only publish-safe bytes."""

    def __init__(
        self,
        root: Path,
        *,
        expected_identity: tuple[int, int, int],
    ) -> None:
        super().__init__(root, probe_directory_rename=False)
        try:
            if os.name == "nt":
                _require_identity(
                    root,
                    expected_identity,
                    "export_publish_identity_changed",
                )
            else:
                root_fd = self._posix_directory_fds.get(root)
                if root_fd is None or _stat_identity(os.fstat(root_fd)) != expected_identity:
                    raise YuvinStateMigrationError("export_publish_identity_changed")
                _require_identity(
                    root,
                    expected_identity,
                    "export_publish_identity_changed",
                )
        except Exception:
            self.close_identity_hold()
            raise

    def write_public_bytes(self, path: Path, encoded: bytes) -> None:
        fd = self.create_file(path)
        try:
            _write_all(fd, encoded)
            os.fsync(fd)
            self._retire_completed_file(path, fd)
        except Exception as exc:
            raise YuvinStateMigrationError("export_ciphertext_write_failed") from exc

    def _retire_completed_file(self, path: Path, fd: int) -> None:
        """Release one durable ciphertext descriptor without pathname cleanup."""

        if self._file_fds_by_path.get(path) != fd or fd not in self._file_fds:
            raise YuvinStateMigrationError("export_ciphertext_descriptor_invalid")
        if os.name == "nt":
            try:
                self._set_windows_disposition(fd, enabled=False, attempts=1)
            except Exception as exc:
                raise YuvinStateMigrationError(
                    "secure_stage_publish_unavailable"
                ) from exc
        _close_fd_bounded(fd)
        self._file_fds.remove(fd)
        self._file_fds_by_path.pop(path, None)
        self._file_delete_armed.pop(fd, None)

    def write_public_json(self, path: Path, payload: Any) -> bytes:
        encoded = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")
        self.write_public_bytes(path, encoded)
        return encoded

    def prepare_complete_marker(self) -> None:
        """Durably close payload files while retaining the exact directory hold."""

        if os.name == "nt":
            try:
                for fd in self._file_fds:
                    self._set_windows_disposition(fd, enabled=False, attempts=1)
            except Exception as exc:
                self._arm_all_windows_files()
                raise YuvinStateMigrationError("secure_stage_publish_unavailable") from exc
            for fd in reversed(self._file_fds):
                _close_fd_bounded(fd)
            self._file_fds.clear()
            self._file_fds_by_path.clear()
            self._file_delete_armed.clear()
            return
        try:
            for fd in self._posix_directory_fds.values():
                os.fsync(fd)
        except OSError as exc:
            raise YuvinStateMigrationError("secure_stage_publish_unavailable") from exc
        for fd in reversed(self._file_fds):
            _close_fd_bounded(fd)
        self._file_fds.clear()
        self._file_fds_by_path.clear()

    def close_identity_hold(self) -> None:
        """Release held identities without deleting any final bundle entry."""

        for fd in reversed(self._file_fds):
            _close_fd_bounded(fd)
        self._file_fds.clear()
        self._file_fds_by_path.clear()
        self._file_delete_armed.clear()
        if os.name == "nt":
            for handle in reversed(self._directory_handles):
                _win_close_handle(handle)
            self._directory_handles.clear()
            return
        self._close_posix_descriptors()

    def dispose(self) -> None:
        """Leave closed ciphertext residue and never delete by a named path."""

        self.close_identity_hold()

    def require_named_identity(
        self,
        expected_identity: tuple[int, int, int],
    ) -> None:
        """Bind the named command path to the still-held final directory."""

        if os.name == "nt":
            if not self._directory_handles:
                raise YuvinStateMigrationError("export_publish_identity_changed")
        else:
            root_fd = self._posix_directory_fds.get(self.root)
            if root_fd is None or _stat_identity(os.fstat(root_fd)) != expected_identity:
                raise YuvinStateMigrationError("export_publish_identity_changed")
        _require_identity(
            self.root,
            expected_identity,
            "export_publish_identity_changed",
        )


def _posix_rename_noreplace(
    source_directory_fd: int,
    source_name: str,
    target_directory_fd: int,
    target_name: str,
) -> None:
    """Rename one owned entry without replacing a raced final component."""
    if os.name == "nt":
        raise OSError("POSIX rename is unavailable")
    libc = ctypes.CDLL(None, use_errno=True)
    renameat2 = getattr(libc, "renameat2", None)
    if renameat2 is None:
        raise OSError("renameat2 is unavailable")
    renameat2.argtypes = (
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_uint,
    )
    renameat2.restype = ctypes.c_int
    result = renameat2(
        int(source_directory_fd),
        os.fsencode(source_name),
        int(target_directory_fd),
        os.fsencode(target_name),
        1,  # RENAME_NOREPLACE
    )
    if result != 0:
        error_number = ctypes.get_errno()
        raise OSError(error_number, os.strerror(error_number))


def _win_create_owned_file(path: Path) -> int:
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    create_file = kernel32.CreateFileW
    create_file.argtypes = (
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    )
    create_file.restype = wintypes.HANDLE
    handle = create_file(
        str(path),
        _WIN_GENERIC_READ | _WIN_GENERIC_WRITE | _WIN_DELETE,
        _WIN_FILE_SHARE_READ | _WIN_FILE_SHARE_WRITE,
        None,
        _WIN_CREATE_NEW,
        _WIN_FILE_ATTRIBUTE_NORMAL | _WIN_FILE_FLAG_OPEN_REPARSE_POINT,
        None,
    )
    invalid = ctypes.c_void_p(-1).value
    if int(handle) == int(invalid):
        raise OSError(ctypes.get_last_error(), "owned file create failed")
    try:
        return msvcrt.open_osfhandle(int(handle), os.O_RDWR | int(getattr(os, "O_BINARY", 0)))
    except Exception:
        close_handle = kernel32.CloseHandle
        close_handle.argtypes = (wintypes.HANDLE,)
        close_handle.restype = wintypes.BOOL
        close_handle(handle)
        raise


def _win_open_owned_directory(path: Path) -> int:
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    create_file = kernel32.CreateFileW
    create_file.argtypes = (
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    )
    create_file.restype = wintypes.HANDLE
    handle = create_file(
        str(path),
        _WIN_GENERIC_READ | _WIN_DELETE,
        _WIN_FILE_SHARE_READ | _WIN_FILE_SHARE_WRITE,
        None,
        _WIN_OPEN_EXISTING,
        _WIN_FILE_FLAG_BACKUP_SEMANTICS | _WIN_FILE_FLAG_OPEN_REPARSE_POINT,
        None,
    )
    invalid = ctypes.c_void_p(-1).value
    if int(handle) == int(invalid):
        raise OSError(ctypes.get_last_error(), "owned directory open failed")
    return int(handle)


def _win_mark_fd_delete(fd: int) -> None:
    _win_set_fd_delete(fd, enabled=True)


def _win_set_fd_delete(fd: int, *, enabled: bool) -> None:
    _win_set_handle_delete(msvcrt.get_osfhandle(fd), enabled=enabled)


def _win_mark_handle_delete(handle: int) -> None:
    _win_set_handle_delete(handle, enabled=True)


def _win_set_handle_delete(handle: int, *, enabled: bool) -> None:
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    set_information = kernel32.SetFileInformationByHandle
    set_information.argtypes = (
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
    )
    set_information.restype = wintypes.BOOL
    delete_file = wintypes.BOOL(enabled)
    if not set_information(
        wintypes.HANDLE(handle),
        _WIN_FILE_DISPOSITION_INFO_CLASS,
        ctypes.byref(delete_file),
        ctypes.sizeof(delete_file),
    ):
        raise OSError(ctypes.get_last_error(), "owned handle disposal failed")


def _win_close_handle(handle: int) -> None:
    if os.name == "nt" and handle:
        close_handle = ctypes.WinDLL("kernel32", use_last_error=True).CloseHandle
        close_handle.argtypes = (wintypes.HANDLE,)
        close_handle.restype = wintypes.BOOL
        close_handle(wintypes.HANDLE(handle))


def _close_fd_bounded(fd: int) -> None:
    try:
        os.close(fd)
    except OSError:
        pass


def _write_all(fd: int, payload: bytes) -> None:
    view = memoryview(payload)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise OSError("short write")
        view = view[written:]


def _open_trusted_claim_root(
    root: Path,
    expected_identity: tuple[int, int, int],
) -> tuple[Path, int]:
    """Hold the exact claim target and return a write path bound to that hold."""

    if os.name == "nt":
        raw_handle = _win_open_owned_directory(root)
        try:
            fd = msvcrt.open_osfhandle(raw_handle, os.O_RDONLY)
        except Exception:
            _win_close_handle(raw_handle)
            raise
        trusted_root = root
    else:
        flags = os.O_RDONLY | int(getattr(os, "O_DIRECTORY", 0))
        flags |= int(getattr(os, "O_NOFOLLOW", 0))
        fd = os.open(root, flags)
        trusted_root = Path(f"/proc/self/fd/{fd}")
        if not trusted_root.is_dir():
            trusted_root = Path(f"/dev/fd/{fd}")
        if not trusted_root.is_dir():
            _close_fd_bounded(fd)
            raise YuvinStateMigrationError("trusted_claim_root_unavailable")
    if _stat_identity(os.fstat(fd)) != expected_identity:
        _close_fd_bounded(fd)
        raise YuvinStateMigrationError("target_claim_root_identity_changed")
    _require_identity(root, expected_identity, "target_claim_root_identity_changed")
    return trusted_root, fd


def _open_trusted_regular(
    root_fd: int,
    relative_path: PurePosixPath,
    *,
    windows_path: Path,
) -> int:
    if os.name == "nt":
        return _open_regular_readonly(windows_path)
    parts = relative_path.parts
    if not parts or any(part in {"", ".", ".."} for part in parts):
        raise YuvinStateMigrationError("target_claim_descriptor_invalid")
    directory_fd = os.dup(root_fd)
    try:
        directory_flags = os.O_RDONLY | int(getattr(os, "O_DIRECTORY", 0))
        directory_flags |= int(getattr(os, "O_NOFOLLOW", 0))
        for part in parts[:-1]:
            next_fd = os.open(part, directory_flags, dir_fd=directory_fd)
            os.close(directory_fd)
            directory_fd = next_fd
        file_flags = os.O_RDONLY | int(getattr(os, "O_NOFOLLOW", 0))
        fd = os.open(parts[-1], file_flags, dir_fd=directory_fd)
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode) or _is_link_or_reparse(opened):
            os.close(fd)
            raise YuvinStateMigrationError("target_claim_descriptor_invalid")
        return fd
    except YuvinStateMigrationError:
        raise
    except OSError as exc:
        raise YuvinStateMigrationError("target_claim_descriptor_invalid") from exc
    finally:
        _close_fd_bounded(directory_fd)


def _migration_claim_identity_seed(
    receipt: dict[str, Any],
    *,
    provenance_bytes: bytes,
    root_identity_hash: str,
) -> dict[str, str]:
    binding = json.dumps(
        {
            "schema_version": MIGRATION_RECEIPT_SCHEMA_VERSION,
            "bundle_schema_version": receipt["bundle_schema_version"],
            "recipient_public_key_fingerprint": receipt[
                "recipient_public_key_fingerprint"
            ],
            "command_id": receipt["command_id"],
            "export_manifest_hash": receipt["export_manifest_hash"],
            "target_action_state_hash": receipt["target_action_state_hash"],
            "target_provenance_hash": _sha256_bytes(provenance_bytes),
            "root_identity_hash": root_identity_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    digest = hashlib.sha256(b"yuvin.migration.claim.v1\x00" + binding).hexdigest()
    return {
        "installation_id": f"migration-{digest[:32]}",
        "binding_nonce_hash": _sha256_bytes(
            b"yuvin.migration.binding.v1\x00" + binding
        ),
        "bootstrap_recovery_nonce_hash": _sha256_bytes(
            b"yuvin.migration.recovery.v1\x00" + binding
        ),
        "created_at_utc": str(receipt["created_at_utc"]),
    }


def _read_x25519_public_key(path: Path) -> PublicKey:
    """Read one canonical base64 X25519 public key through a no-follow snapshot."""

    _assert_existing_regular_file_no_links(
        path,
        "recipient_key_link_or_reparse_rejected",
    )
    encoded = _read_regular_file(path, maximum_bytes=128)
    try:
        if not encoded or any(byte in b" \t\r\n" for byte in encoded):
            raise ValueError("non-canonical key encoding")
        raw = base64.b64decode(encoded, validate=True)
        if len(raw) != _X25519_PUBLIC_KEY_BYTES:
            raise ValueError("invalid X25519 public-key length")
        if base64.b64encode(raw) != encoded:
            raise ValueError("non-canonical key encoding")
        public_key = PublicKey(raw)
        # libsodium rejects low-order Curve25519 points only when the key is
        # actually used.  Prove recipient usability before source discovery.
        SealedBox(public_key).encrypt(secrets.token_bytes(32))
        return public_key
    except Exception as exc:
        raise YuvinStateMigrationError("recipient_key_invalid") from exc


def _read_x25519_private_key(path: Path) -> PrivateKey:
    """Read one canonical base64 X25519 private key through a no-follow snapshot."""

    _assert_existing_regular_file_no_links(
        path,
        "recipient_key_link_or_reparse_rejected",
    )
    encoded = _read_regular_file(path, maximum_bytes=128)
    try:
        if not encoded or any(byte in b" \t\r\n" for byte in encoded):
            raise ValueError("non-canonical key encoding")
        raw = base64.b64decode(encoded, validate=True)
        if len(raw) != _X25519_PUBLIC_KEY_BYTES:
            raise ValueError("invalid X25519 private-key length")
        if base64.b64encode(raw) != encoded:
            raise ValueError("non-canonical key encoding")
        return PrivateKey(raw)
    except Exception as exc:
        raise YuvinStateMigrationError("recipient_key_invalid") from exc


def _payload_associated_data(*, command_id: str, payload_id: str) -> bytes:
    return (
        b"yuvin.state_backup.v2\x00"
        + command_id.encode("utf-8")
        + b"\x00"
        + payload_id.encode("ascii")
    )


def _seal_payload(
    key: bytes,
    *,
    payload_id: str,
    command_id: str,
    plaintext: bytes,
) -> bytes:
    nonce = secrets.token_bytes(_SEALED_PAYLOAD_NONCE_BYTES)
    ciphertext_and_tag = AESGCM(key).encrypt(
        nonce,
        plaintext,
        _payload_associated_data(command_id=command_id, payload_id=payload_id),
    )
    return nonce + ciphertext_and_tag


def _unseal_payload(
    key: bytes,
    *,
    payload_id: str,
    command_id: str,
    ciphertext: bytes,
    reason_code: str,
) -> bytes:
    if len(ciphertext) < _SEALED_PAYLOAD_NONCE_BYTES + _SEALED_STAGE_TAG_BYTES:
        raise YuvinStateMigrationError(reason_code)
    nonce = ciphertext[:_SEALED_PAYLOAD_NONCE_BYTES]
    encrypted = ciphertext[_SEALED_PAYLOAD_NONCE_BYTES:]
    try:
        return AESGCM(key).decrypt(
            nonce,
            encrypted,
            _payload_associated_data(command_id=command_id, payload_id=payload_id),
        )
    except Exception as exc:
        raise YuvinStateMigrationError(reason_code) from exc


def _new_sealed_payload(
    key: bytes,
    *,
    command_id: str,
    plaintext: bytes,
) -> _SealedPayload:
    payload_id = secrets.token_hex(16)
    ciphertext = _seal_payload(
        key,
        payload_id=payload_id,
        command_id=command_id,
        plaintext=plaintext,
    )
    return _SealedPayload(
        payload_id=payload_id,
        ciphertext=ciphertext,
        ciphertext_sha256=_sha256_bytes(ciphertext),
    )


def _write_ciphertext_exclusive(
    stage: _CiphertextStage,
    payload: _SealedPayload,
) -> None:
    stage.write_public_bytes(
        stage.root
        / BACKUP_PAYLOAD_DIRECTORY_NAME
        / f"{payload.payload_id}.bin",
        payload.ciphertext,
    )


def _outer_payload_record(payload: _SealedPayload) -> dict[str, Any]:
    record = {
        "payload_id": payload.payload_id,
        "ciphertext_sha256": payload.ciphertext_sha256,
        "ciphertext_byte_count": len(payload.ciphertext),
    }
    if frozenset(record) != _OUTER_PAYLOAD_KEYS:
        raise YuvinStateMigrationError("sealed_export_outer_manifest_invalid")
    return record


def _validate_sealed_outer_manifest(payload: Any) -> dict[str, Any]:
    if not isinstance(payload, dict) or frozenset(payload) != _OUTER_MANIFEST_KEYS:
        raise YuvinStateMigrationError("sealed_export_outer_manifest_invalid")
    if payload.get("schema_version") != SEALED_BACKUP_SCHEMA_VERSION:
        raise YuvinStateMigrationError("sealed_export_outer_manifest_invalid")
    if not isinstance(payload.get("command_id"), str) or not _COMMAND_PATTERN.fullmatch(
        payload["command_id"]
    ):
        raise YuvinStateMigrationError("sealed_export_outer_manifest_invalid")
    if not _valid_utc_timestamp(payload.get("created_at_utc")):
        raise YuvinStateMigrationError("sealed_export_outer_manifest_invalid")
    if not isinstance(payload.get("recipient_public_key_fingerprint"), str) or not _HASH_PATTERN.fullmatch(
        payload["recipient_public_key_fingerprint"]
    ):
        raise YuvinStateMigrationError("sealed_export_outer_manifest_invalid")
    if payload.get("source_mutation_count") != 0 or isinstance(
        payload.get("source_mutation_count"), bool
    ):
        raise YuvinStateMigrationError("sealed_export_outer_manifest_invalid")
    wrapped = payload.get("wrapped_content_key")
    try:
        if not isinstance(wrapped, str) or not wrapped:
            raise ValueError("wrapped key absent")
        wrapped_bytes = base64.b64decode(wrapped.encode("ascii"), validate=True)
        if base64.b64encode(wrapped_bytes).decode("ascii") != wrapped:
            raise ValueError("wrapped key encoding is not canonical")
        if len(wrapped_bytes) != 32 + crypto_box_SEALBYTES:
            raise ValueError("wrapped key length invalid")
    except (UnicodeEncodeError, ValueError, TypeError, binascii.Error) as exc:
        raise YuvinStateMigrationError("sealed_export_outer_manifest_invalid") from exc
    records = payload.get("payloads")
    if not isinstance(records, list) or not records or len(records) > _MAX_MANIFEST_FILES + 1:
        raise YuvinStateMigrationError("sealed_export_outer_manifest_invalid")
    payload_ids: set[str] = set()
    ciphertext_total_bytes = 0
    for record in records:
        if not isinstance(record, dict) or frozenset(record) != _OUTER_PAYLOAD_KEYS:
            raise YuvinStateMigrationError("sealed_export_outer_manifest_invalid")
        payload_id = record.get("payload_id")
        digest = record.get("ciphertext_sha256")
        byte_count = record.get("ciphertext_byte_count")
        if not isinstance(payload_id, str) or not _PAYLOAD_ID_PATTERN.fullmatch(payload_id):
            raise YuvinStateMigrationError("sealed_export_outer_manifest_invalid")
        if payload_id in payload_ids:
            raise YuvinStateMigrationError("sealed_export_outer_manifest_invalid")
        if not isinstance(digest, str) or not _HASH_PATTERN.fullmatch(digest):
            raise YuvinStateMigrationError("sealed_export_outer_manifest_invalid")
        if (
            not isinstance(byte_count, int)
            or isinstance(byte_count, bool)
            or byte_count < _SEALED_PAYLOAD_NONCE_BYTES + _SEALED_STAGE_TAG_BYTES
        ):
            raise YuvinStateMigrationError("sealed_export_outer_manifest_invalid")
        if byte_count > _MAX_SEALED_PAYLOAD_CIPHERTEXT_BYTES:
            raise YuvinStateMigrationError("sealed_export_payload_too_large")
        ciphertext_total_bytes += byte_count
        if ciphertext_total_bytes > _MAX_SEALED_BUNDLE_CIPHERTEXT_BYTES:
            raise YuvinStateMigrationError("sealed_export_bundle_too_large")
        payload_ids.add(payload_id)
    index_id = payload.get("encrypted_index_payload_id")
    if not isinstance(index_id, str) or index_id not in payload_ids:
        raise YuvinStateMigrationError("sealed_export_outer_manifest_invalid")
    index_record = next(
        record for record in records if record["payload_id"] == index_id
    )
    if int(index_record["ciphertext_byte_count"]) > _MAX_SEALED_INDEX_CIPHERTEXT_BYTES:
        raise YuvinStateMigrationError("sealed_export_index_invalid")
    return payload


def _validate_sealed_complete_marker(
    payload: Any,
    *,
    outer: dict[str, Any],
    manifest_bytes: bytes,
) -> dict[str, Any]:
    if not isinstance(payload, dict) or frozenset(payload) != _SEALED_BACKUP_RECEIPT_KEYS:
        raise YuvinStateMigrationError("sealed_export_complete_marker_invalid")
    integer_fields = (
        "file_count",
        "ciphertext_payload_count",
        "ciphertext_total_bytes",
        "source_mutation_count",
    )
    if any(
        type(payload.get(field_name)) is not int or int(payload[field_name]) < 0
        for field_name in integer_fields
    ):
        raise YuvinStateMigrationError("sealed_export_complete_marker_invalid")
    expected_total = sum(
        int(record["ciphertext_byte_count"])
        for record in outer["payloads"]
    )
    if (
        payload.get("schema_version") != SEALED_BACKUP_RECEIPT_SCHEMA_VERSION
        or payload.get("command_id") != outer["command_id"]
        or payload.get("created_at_utc") != outer["created_at_utc"]
        or payload.get("recipient_public_key_fingerprint")
        != outer["recipient_public_key_fingerprint"]
        or payload.get("ciphertext_payload_count") != len(outer["payloads"])
        or payload.get("ciphertext_total_bytes") != expected_total
        or payload.get("manifest_sha256") != _sha256_bytes(manifest_bytes)
        or payload.get("manifest_file_name") != BACKUP_MANIFEST_FILE_NAME
        or payload.get("complete_marker_file_name")
        != BACKUP_COMPLETE_MARKER_FILE_NAME
        or payload.get("source_mutation_count") != 0
        or payload.get("complete_export") is not True
        or payload.get("secret_values") != "<never emitted>"
    ):
        raise YuvinStateMigrationError("sealed_export_complete_marker_invalid")
    return payload


def _validate_sealed_index(
    payload: Any,
    *,
    outer: dict[str, Any],
) -> tuple[list[dict[str, Any]], str]:
    if not isinstance(payload, dict) or frozenset(payload) != _SEALED_INDEX_KEYS:
        raise YuvinStateMigrationError("sealed_export_index_invalid")
    observation_hash = payload.get("source_observation_hash")
    if (
        payload.get("schema_version") != SEALED_BACKUP_INDEX_SCHEMA_VERSION
        or payload.get("command_id") != outer["command_id"]
        or not isinstance(observation_hash, str)
        or not _HASH_PATTERN.fullmatch(observation_hash)
        or payload.get("source_mutation_count") != 0
        or isinstance(payload.get("source_mutation_count"), bool)
    ):
        raise YuvinStateMigrationError("sealed_export_index_invalid")
    files = payload.get("files")
    if not isinstance(files, list) or len(files) > _MAX_MANIFEST_FILES:
        raise YuvinStateMigrationError("sealed_export_index_invalid")
    relative_paths: set[str] = set()
    payload_ids: set[str] = set()
    plaintext_total_bytes = 0
    for item in files:
        if not isinstance(item, dict) or frozenset(item) != _SEALED_INDEX_FILE_KEYS:
            raise YuvinStateMigrationError("sealed_export_index_invalid")
        try:
            relative_path = _validate_relative_path(item.get("relative_path"))
        except YuvinStateMigrationError as exc:
            raise YuvinStateMigrationError("sealed_export_index_invalid") from exc
        digest = item.get("plaintext_sha256")
        byte_count = item.get("plaintext_byte_count")
        payload_id = item.get("payload_id")
        if (
            relative_path in relative_paths
            or not isinstance(digest, str)
            or not _HASH_PATTERN.fullmatch(digest)
            or type(byte_count) is not int
            or byte_count < 0
            or not isinstance(payload_id, str)
            or not _PAYLOAD_ID_PATTERN.fullmatch(payload_id)
            or payload_id in payload_ids
            or payload_id == outer["encrypted_index_payload_id"]
        ):
            raise YuvinStateMigrationError("sealed_export_index_invalid")
        if byte_count > _MAX_SEALED_PAYLOAD_PLAINTEXT_BYTES:
            raise YuvinStateMigrationError("sealed_export_payload_too_large")
        plaintext_total_bytes += byte_count
        if plaintext_total_bytes > _MAX_SEALED_BUNDLE_CIPHERTEXT_BYTES:
            raise YuvinStateMigrationError("sealed_export_bundle_too_large")
        item["relative_path"] = relative_path
        relative_paths.add(relative_path)
        payload_ids.add(payload_id)
    if [item["relative_path"] for item in files] != sorted(relative_paths):
        raise YuvinStateMigrationError("sealed_export_index_invalid")
    outer_payload_ids = {
        str(record["payload_id"])
        for record in outer["payloads"]
    }
    if payload_ids != outer_payload_ids - {outer["encrypted_index_payload_id"]}:
        raise YuvinStateMigrationError("sealed_export_index_invalid")
    return files, observation_hash


def _read_verified_sealed_ciphertext(
    bundle_root: Path,
    *,
    payload_id: str,
    record: dict[str, Any],
    bundle_metadata: dict[str, tuple[Any, ...]],
) -> bytes:
    """Read exactly one bounded ciphertext and verify its authenticated record."""

    relative_path = f"{BACKUP_PAYLOAD_DIRECTORY_NAME}/{payload_id}.bin"
    snapshot_item = bundle_metadata.get(relative_path)
    declared_bytes = int(record["ciphertext_byte_count"])
    if (
        snapshot_item is None
        or snapshot_item[0] != "file"
        or int(snapshot_item[4]) != declared_bytes
    ):
        raise YuvinStateMigrationError("sealed_export_ciphertext_integrity_mismatch")
    if declared_bytes > _MAX_SEALED_PAYLOAD_CIPHERTEXT_BYTES:
        raise YuvinStateMigrationError("sealed_export_payload_too_large")
    payload_path = bundle_root / BACKUP_PAYLOAD_DIRECTORY_NAME / f"{payload_id}.bin"
    ciphertext = _read_regular_file(
        payload_path,
        maximum_bytes=min(
            declared_bytes,
            _MAX_SEALED_PAYLOAD_CIPHERTEXT_BYTES,
        ),
    )
    _require_identity(
        payload_path,
        tuple(int(value) for value in snapshot_item[1:4]),
        "sealed_export_inventory_changed",
    )
    if (
        len(ciphertext) != declared_bytes
        or _sha256_bytes(ciphertext) != record["ciphertext_sha256"]
    ):
        raise YuvinStateMigrationError("sealed_export_ciphertext_integrity_mismatch")
    return ciphertext


def _read_sealed_bundle_database(
    manifest_path: Path,
    *,
    manifest_bytes: bytes,
    outer: dict[str, Any],
    recipient_private_key: PrivateKey,
) -> tuple[bytes, str, str]:
    """Authenticate one complete bundle and return only its in-memory SQLite bytes."""

    if manifest_path.name != BACKUP_MANIFEST_FILE_NAME:
        raise YuvinStateMigrationError("sealed_export_manifest_name_invalid")
    bundle_root = manifest_path.parent
    _assert_existing_directory_no_links(
        bundle_root,
        "export_directory_link_or_reparse_rejected",
    )
    outer_records = {
        str(record["payload_id"]): record
        for record in outer["payloads"]
    }
    expected_files = {
        BACKUP_MANIFEST_FILE_NAME,
        BACKUP_COMPLETE_MARKER_FILE_NAME,
        *(
            f"{BACKUP_PAYLOAD_DIRECTORY_NAME}/{payload_id}.bin"
            for payload_id in outer_records
        ),
    }
    bundle_snapshot = _capture_tree_metadata(
        bundle_root,
        link_reason="sealed_export_link_or_reparse_rejected",
        expected_files=expected_files,
        expected_directories={BACKUP_PAYLOAD_DIRECTORY_NAME},
        unexpected_reason="sealed_export_inventory_invalid",
        maximum_entries=len(expected_files) + 1,
    )
    actual_files = {
        relative_path
        for relative_path, item in bundle_snapshot.items()
        if item[0] == "file"
    }
    actual_directories = {
        relative_path
        for relative_path, item in bundle_snapshot.items()
        if item[0] == "directory"
    }
    if BACKUP_COMPLETE_MARKER_FILE_NAME not in actual_files:
        raise YuvinStateMigrationError("sealed_export_incomplete")
    if actual_files != expected_files or actual_directories != {BACKUP_PAYLOAD_DIRECTORY_NAME}:
        raise YuvinStateMigrationError("sealed_export_inventory_invalid")
    manifest_item = bundle_snapshot.get(BACKUP_MANIFEST_FILE_NAME)
    if (
        manifest_item is None
        or manifest_item[0] != "file"
        or manifest_item[4] != len(manifest_bytes)
    ):
        raise YuvinStateMigrationError("sealed_export_inventory_invalid")
    _require_identity(
        manifest_path,
        tuple(int(value) for value in manifest_item[1:4]),
        "sealed_export_inventory_changed",
    )
    observed_ciphertext_total = sum(
        int(bundle_snapshot[
            f"{BACKUP_PAYLOAD_DIRECTORY_NAME}/{payload_id}.bin"
        ][4])
        for payload_id in outer_records
    )
    if observed_ciphertext_total > _MAX_SEALED_BUNDLE_CIPHERTEXT_BYTES:
        raise YuvinStateMigrationError("sealed_export_bundle_too_large")
    if any(
        int(bundle_snapshot[
            f"{BACKUP_PAYLOAD_DIRECTORY_NAME}/{payload_id}.bin"
        ][4])
        > _MAX_SEALED_PAYLOAD_CIPHERTEXT_BYTES
        for payload_id in outer_records
    ):
        raise YuvinStateMigrationError("sealed_export_payload_too_large")
    if any(
        int(bundle_snapshot[
            f"{BACKUP_PAYLOAD_DIRECTORY_NAME}/{payload_id}.bin"
        ][4])
        != int(record["ciphertext_byte_count"])
        for payload_id, record in outer_records.items()
    ):
        raise YuvinStateMigrationError("sealed_export_ciphertext_integrity_mismatch")

    private_fingerprint = _sha256_bytes(bytes(recipient_private_key.public_key))
    if private_fingerprint != outer["recipient_public_key_fingerprint"]:
        raise YuvinStateMigrationError("recipient_key_mismatch")
    try:
        wrapped_content_key = base64.b64decode(
            outer["wrapped_content_key"].encode("ascii"),
            validate=True,
        )
        content_key = SealedBox(recipient_private_key).decrypt(wrapped_content_key)
    except Exception as exc:
        raise YuvinStateMigrationError("recipient_key_mismatch") from exc
    if len(content_key) != 32:
        raise YuvinStateMigrationError("recipient_key_mismatch")

    complete_path = bundle_root / BACKUP_COMPLETE_MARKER_FILE_NAME
    complete_item = bundle_snapshot[BACKUP_COMPLETE_MARKER_FILE_NAME]
    if int(complete_item[4]) > _MAX_MANIFEST_BYTES:
        raise YuvinStateMigrationError("sealed_export_complete_marker_invalid")
    complete_bytes = _read_regular_file(
        complete_path,
        maximum_bytes=_MAX_MANIFEST_BYTES,
    )
    if len(complete_bytes) > _MAX_MANIFEST_BYTES:
        raise YuvinStateMigrationError("sealed_export_complete_marker_invalid")
    try:
        complete_marker = _strict_json_loads(complete_bytes)
    except Exception as exc:
        raise YuvinStateMigrationError("sealed_export_complete_marker_invalid") from exc
    complete_marker = _validate_sealed_complete_marker(
        complete_marker,
        outer=outer,
        manifest_bytes=manifest_bytes,
    )

    export_command_id = str(outer["command_id"])
    index_payload_id = str(outer["encrypted_index_payload_id"])
    index_ciphertext = _read_verified_sealed_ciphertext(
        bundle_root,
        payload_id=index_payload_id,
        record=outer_records[index_payload_id],
        bundle_metadata=bundle_snapshot,
    )
    index_plaintext = _unseal_payload(
        content_key,
        payload_id=index_payload_id,
        command_id=export_command_id,
        ciphertext=index_ciphertext,
        reason_code="sealed_export_index_authentication_failed",
    )
    del index_ciphertext
    index_bytes = bytes(index_plaintext)
    del index_plaintext
    if len(index_bytes) > _MAX_MANIFEST_BYTES:
        raise YuvinStateMigrationError("sealed_export_index_invalid")
    try:
        index = _strict_json_loads(index_bytes)
    except Exception as exc:
        raise YuvinStateMigrationError("sealed_export_index_invalid") from exc
    index_files, observation_hash = _validate_sealed_index(index, outer=outer)
    del index
    del index_bytes
    if complete_marker["file_count"] != len(index_files):
        raise YuvinStateMigrationError("sealed_export_complete_marker_invalid")
    indexed_paths = {str(item["relative_path"]) for item in index_files}
    if any(
        sidecar in indexed_paths
        for sidecar in (
            _ACTION_DB_RELATIVE_PATH + "-wal",
            _ACTION_DB_RELATIVE_PATH + "-shm",
            _ACTION_DB_RELATIVE_PATH + "-journal",
        )
    ):
        raise YuvinStateMigrationError("canonical_action_database_not_checkpointed")

    database_bytes: bytes | None = None
    for item in index_files:
        payload_id = str(item["payload_id"])
        ciphertext = _read_verified_sealed_ciphertext(
            bundle_root,
            payload_id=payload_id,
            record=outer_records[payload_id],
            bundle_metadata=bundle_snapshot,
        )
        plaintext = _unseal_payload(
            content_key,
            payload_id=payload_id,
            command_id=export_command_id,
            ciphertext=ciphertext,
            reason_code="sealed_export_payload_authentication_failed",
        )
        del ciphertext
        if (
            len(plaintext) != item["plaintext_byte_count"]
            or _sha256_bytes(plaintext) != item["plaintext_sha256"]
        ):
            raise YuvinStateMigrationError("sealed_export_plaintext_integrity_mismatch")
        relative_path = str(item["relative_path"])
        if relative_path == _ACTION_DB_RELATIVE_PATH:
            database_bytes = bytes(plaintext)
        del plaintext
    if _capture_tree_metadata(
        bundle_root,
        link_reason="sealed_export_link_or_reparse_rejected",
        expected_files=expected_files,
        expected_directories={BACKUP_PAYLOAD_DIRECTORY_NAME},
        unexpected_reason="sealed_export_inventory_invalid",
        maximum_entries=len(expected_files) + 1,
    ) != bundle_snapshot:
        raise YuvinStateMigrationError("sealed_export_inventory_changed")
    if database_bytes is None:
        raise YuvinStateMigrationError("canonical_action_database_missing")
    if len(database_bytes) > _MAX_CANONICAL_DATABASE_BYTES:
        raise YuvinStateMigrationError("canonical_action_database_too_large")
    return database_bytes, observation_hash, private_fingerprint


def _write_complete_marker_exclusive(
    bundle: _CiphertextStage,
    *,
    expected_identity: tuple[int, int, int],
    receipt: YuvinStateBackupReceiptV2,
) -> None:
    """Publish the complete marker last without deleting a faulted temporary."""

    bundle_root = bundle.root
    encoded = json.dumps(
        receipt,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    temporary_name = f".incomplete-{secrets.token_hex(16)}.json"
    complete_path = bundle_root / BACKUP_COMPLETE_MARKER_FILE_NAME
    temporary_path = bundle_root / temporary_name
    if os.name == "nt":
        file_fd: int | None = None
        try:
            if not bundle._directory_handles:
                raise YuvinStateMigrationError("export_publish_identity_changed")
            _require_identity(
                bundle_root,
                expected_identity,
                "export_publish_identity_changed",
            )
            file_fd = _win_create_owned_file(temporary_path)
            _write_all(file_fd, encoded)
            os.fsync(file_fd)
            _close_fd_bounded(file_fd)
            file_fd = None
            _require_identity(
                bundle_root,
                expected_identity,
                "export_publish_identity_changed",
            )
            os.rename(temporary_path, complete_path)
            _require_identity(
                bundle_root,
                expected_identity,
                "export_publish_identity_changed",
            )
            return
        except YuvinStateMigrationError:
            raise
        except Exception as exc:
            raise YuvinStateMigrationError("export_complete_marker_failed") from exc
        finally:
            if file_fd is not None:
                _close_fd_bounded(file_fd)

    directory_fd = bundle._posix_directory_fds.get(bundle_root)
    if directory_fd is None:
        raise YuvinStateMigrationError("export_publish_identity_changed")
    file_fd = None
    try:
        if _stat_identity(os.fstat(directory_fd)) != expected_identity:
            raise YuvinStateMigrationError("export_publish_identity_changed")
        _require_identity(
            bundle_root,
            expected_identity,
            "export_publish_identity_changed",
        )
        file_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        file_flags |= int(getattr(os, "O_NOFOLLOW", 0))
        file_fd = os.open(temporary_name, file_flags, 0o600, dir_fd=directory_fd)
        _write_all(file_fd, encoded)
        os.fsync(file_fd)
        _close_fd_bounded(file_fd)
        file_fd = None
        os.fsync(directory_fd)
        _posix_rename_noreplace(
            directory_fd,
            temporary_name,
            directory_fd,
            BACKUP_COMPLETE_MARKER_FILE_NAME,
        )
    except YuvinStateMigrationError:
        raise
    except Exception as exc:
        raise YuvinStateMigrationError("export_complete_marker_failed") from exc
    finally:
        if file_fd is not None:
            _close_fd_bounded(file_fd)


def _export_legacy_state_root_impl(
    source_state_root: str | Path,
    *,
    export_root: str | Path,
    command_id: str,
    recipient_public_key_file: str | Path,
    expected_observation_hash: str = "",
) -> YuvinStateBackupReceiptV2:
    """Seal a read-only source snapshot into an opaque recipient-owned bundle."""

    normalized_command = _validate_command_id(command_id)
    recipient_public_key = _read_x25519_public_key(
        Path(recipient_public_key_file).expanduser()
    )
    recipient_key_bytes = bytes(recipient_public_key)
    recipient_fingerprint = _sha256_bytes(recipient_key_bytes)
    source = Path(source_state_root).expanduser()
    try:
        source_stat = source.lstat()
    except OSError as exc:
        raise YuvinStateMigrationError("source_root_unavailable") from exc
    if _is_link_or_reparse(source_stat) or not stat.S_ISDIR(source_stat.st_mode):
        raise YuvinStateMigrationError("source_root_unavailable")
    _assert_existing_directory_no_links(source, "source_link_or_reparse_rejected")
    source_metadata = _capture_tree_metadata(
        source,
        link_reason="source_link_or_reparse_rejected",
        unexpected_reason="sealed_export_bundle_too_large",
        maximum_entries=_MAX_MANIFEST_FILES + 1,
    )
    source_projection = _validate_sealed_source_metadata(
        source_metadata,
        command_id=normalized_command,
    )
    observation = classify_state_root(source)
    if not observation.root_existed or observation.is_symlink_or_reparse_point or observation.failure_reason:
        raise YuvinStateMigrationError("source_root_unavailable")
    if expected_observation_hash and expected_observation_hash != observation.observation_hash:
        raise YuvinStateMigrationError("source_observation_mismatch")
    destination_root = Path(export_root).expanduser()
    if _path_is_within(destination_root, source):
        raise YuvinStateMigrationError("export_root_overlaps_source")
    _assert_no_existing_link_components(destination_root, "export_root_link_or_reparse_rejected")
    target = destination_root / normalized_command
    if target.exists() or target.is_symlink():
        raise YuvinStateMigrationError("export_target_exists")
    destination_root.mkdir(parents=True, exist_ok=True)
    _assert_existing_directory_no_links(destination_root, "export_root_link_or_reparse_rejected")
    parent_identity = _path_identity(destination_root)
    try:
        target.mkdir()
    except FileExistsError as exc:
        raise YuvinStateMigrationError("export_target_exists") from exc
    bundle_identity = _path_identity(target)
    owned_stage = _CiphertextStage(
        target,
        expected_identity=bundle_identity,
    )
    marker_prepared = False
    try:
        source_snapshot = _capture_tree_inventory(
            source,
            link_reason="source_link_or_reparse_rejected",
            maximum_file_bytes=_MAX_SEALED_PAYLOAD_PLAINTEXT_BYTES,
            maximum_total_bytes=_MAX_SEALED_BUNDLE_CIPHERTEXT_BYTES,
            maximum_entries=_MAX_MANIFEST_FILES + 1,
            file_limit_reason="sealed_export_payload_too_large",
            total_limit_reason="sealed_export_bundle_too_large",
        )
        source_files = sorted(
            (
                (
                    source.joinpath(*PurePosixPath(relative_path).parts),
                    relative_path,
                )
                for relative_path, item in source_snapshot.items()
                if item[0] == "file"
            ),
            key=lambda item: item[1],
        )
        content_key = secrets.token_bytes(32)
        index_files: list[dict[str, Any]] = []
        outer_payloads: list[dict[str, Any]] = []
        ciphertext_total_bytes = 0
        payload_ids: set[str] = set()
        for source_path, relative_path in source_files:
            _require_identity(destination_root, parent_identity, "export_parent_identity_changed")
            _require_identity(target, bundle_identity, "export_publish_identity_changed")
            before_item = source_snapshot[relative_path]
            before_hash, byte_count = str(before_item[4]), int(before_item[5])
            plaintext = _read_regular_file(
                source_path,
                maximum_bytes=byte_count + 1,
            )
            if len(plaintext) != byte_count or _sha256_bytes(plaintext) != before_hash:
                raise YuvinStateMigrationError("source_changed_during_export")
            sealed_payload = _new_sealed_payload(
                content_key,
                command_id=normalized_command,
                plaintext=plaintext,
            )
            del plaintext
            ciphertext_total_bytes += len(sealed_payload.ciphertext)
            if ciphertext_total_bytes > _MAX_SEALED_BUNDLE_CIPHERTEXT_BYTES:
                raise YuvinStateMigrationError("sealed_export_bundle_too_large")
            if sealed_payload.payload_id in payload_ids:
                raise YuvinStateMigrationError("sealed_export_payload_id_collision")
            payload_ids.add(sealed_payload.payload_id)
            _write_ciphertext_exclusive(owned_stage, sealed_payload)
            _require_identity(target, bundle_identity, "export_publish_identity_changed")
            after_source_hash, after_byte_count = _hash_regular_file(
                source_path,
                maximum_bytes=_MAX_SEALED_PAYLOAD_PLAINTEXT_BYTES,
                limit_reason="sealed_export_payload_too_large",
            )
            if (
                before_hash != after_source_hash
                or byte_count != after_byte_count
            ):
                raise YuvinStateMigrationError("source_changed_during_export")
            index_files.append(
                {
                    "relative_path": relative_path,
                    "plaintext_sha256": before_hash,
                    "plaintext_byte_count": byte_count,
                    "payload_id": sealed_payload.payload_id,
                }
            )
            outer_payloads.append(_outer_payload_record(sealed_payload))
            del sealed_payload

        if _capture_tree_inventory(
            source,
            link_reason="source_link_or_reparse_rejected",
            maximum_file_bytes=_MAX_SEALED_PAYLOAD_PLAINTEXT_BYTES,
            maximum_total_bytes=_MAX_SEALED_BUNDLE_CIPHERTEXT_BYTES,
            maximum_entries=_MAX_MANIFEST_FILES + 1,
            file_limit_reason="sealed_export_payload_too_large",
            total_limit_reason="sealed_export_bundle_too_large",
        ) != source_snapshot:
            raise YuvinStateMigrationError("source_changed_during_export")

        created_at = _now_utc()
        encrypted_index = {
            "schema_version": SEALED_BACKUP_INDEX_SCHEMA_VERSION,
            "command_id": normalized_command,
            "source_observation_hash": observation.observation_hash,
            "files": index_files,
            "source_mutation_count": 0,
        }
        encrypted_index_bytes = _encode_canonical_json_capped(
            encrypted_index,
            maximum_bytes=_MAX_MANIFEST_BYTES,
            reason_code="sealed_export_index_invalid",
        )
        del encrypted_index
        if len(encrypted_index_bytes) != source_projection.index_plaintext_bytes:
            raise YuvinStateMigrationError("source_changed_during_export")
        index_payload = _new_sealed_payload(
            content_key,
            command_id=normalized_command,
            plaintext=encrypted_index_bytes,
        )
        del encrypted_index_bytes
        ciphertext_total_bytes += len(index_payload.ciphertext)
        if ciphertext_total_bytes > _MAX_SEALED_BUNDLE_CIPHERTEXT_BYTES:
            raise YuvinStateMigrationError("sealed_export_bundle_too_large")
        if ciphertext_total_bytes != source_projection.ciphertext_total_bytes:
            raise YuvinStateMigrationError("source_changed_during_export")
        if index_payload.payload_id in payload_ids:
            raise YuvinStateMigrationError("sealed_export_payload_id_collision")
        index_payload_id = index_payload.payload_id
        payload_ids.add(index_payload_id)
        _write_ciphertext_exclusive(owned_stage, index_payload)
        _require_identity(target, bundle_identity, "export_publish_identity_changed")
        outer_payloads.append(_outer_payload_record(index_payload))
        del index_payload

        wrapped_content_key = SealedBox(recipient_public_key).encrypt(content_key)
        manifest = {
            "schema_version": SEALED_BACKUP_SCHEMA_VERSION,
            "command_id": normalized_command,
            "created_at_utc": created_at,
            "recipient_public_key_fingerprint": recipient_fingerprint,
            "wrapped_content_key": base64.b64encode(wrapped_content_key).decode("ascii"),
            "payloads": sorted(
                outer_payloads,
                key=lambda item: str(item["payload_id"]),
            ),
            "encrypted_index_payload_id": index_payload_id,
            "source_mutation_count": 0,
        }
        if frozenset(manifest) != _OUTER_MANIFEST_KEYS:
            raise YuvinStateMigrationError("sealed_export_outer_manifest_invalid")
        manifest_bytes = owned_stage.write_public_json(
            target / BACKUP_MANIFEST_FILE_NAME,
            manifest,
        )
        if _capture_tree_inventory(
            source,
            link_reason="source_link_or_reparse_rejected",
            maximum_file_bytes=_MAX_SEALED_PAYLOAD_PLAINTEXT_BYTES,
            maximum_total_bytes=_MAX_SEALED_BUNDLE_CIPHERTEXT_BYTES,
            maximum_entries=_MAX_MANIFEST_FILES + 1,
            file_limit_reason="sealed_export_payload_too_large",
            total_limit_reason="sealed_export_bundle_too_large",
        ) != source_snapshot:
            raise YuvinStateMigrationError("source_changed_during_export")
        _require_identity(destination_root, parent_identity, "export_parent_identity_changed")
        _require_identity(target, bundle_identity, "export_publish_identity_changed")
        receipt = YuvinStateBackupReceiptV2(
            schema_version=SEALED_BACKUP_RECEIPT_SCHEMA_VERSION,
            command_id=normalized_command,
            created_at_utc=created_at,
            recipient_public_key_fingerprint=recipient_fingerprint,
            file_count=len(index_files),
            ciphertext_payload_count=len(outer_payloads),
            ciphertext_total_bytes=ciphertext_total_bytes,
            manifest_sha256=_sha256_bytes(manifest_bytes),
            manifest_file_name=BACKUP_MANIFEST_FILE_NAME,
            complete_marker_file_name=BACKUP_COMPLETE_MARKER_FILE_NAME,
            source_mutation_count=0,
            complete_export=True,
            secret_values="<never emitted>",
        )
        owned_stage.prepare_complete_marker()
        marker_prepared = True
        _write_complete_marker_exclusive(
            owned_stage,
            expected_identity=bundle_identity,
            receipt=receipt,
        )
        owned_stage.require_named_identity(bundle_identity)
        return receipt
    finally:
        if marker_prepared:
            owned_stage.close_identity_hold()
        else:
            owned_stage.dispose()


def _import_canonical_state_export_impl(
    export_manifest: str | Path,
    *,
    target_state_root: str | Path,
    command_id: str,
    recipient_private_key_file: str | Path,
) -> YuvinCanonicalStateMigrationReceiptV1:
    """Import an authenticated sealed bundle into one fresh canonical root."""

    normalized_command = _validate_command_id(command_id)
    target_root = Path(target_state_root).expanduser()
    _assert_target_root_absent(target_root)
    manifest_path = Path(export_manifest).expanduser()
    _assert_existing_regular_file_no_links(manifest_path, "export_manifest_link_or_reparse_rejected")
    manifest_bytes = _read_regular_file(manifest_path, maximum_bytes=_MAX_MANIFEST_BYTES + 1)
    if len(manifest_bytes) > _MAX_MANIFEST_BYTES:
        raise YuvinStateMigrationError("export_manifest_too_large")
    try:
        manifest = _strict_json_loads(manifest_bytes)
    except Exception as exc:
        raise YuvinStateMigrationError("export_manifest_invalid") from exc
    if (
        isinstance(manifest, dict)
        and manifest.get("schema_version") == BACKUP_MANIFEST_SCHEMA_VERSION
    ):
        raise YuvinStateMigrationError("sealed_state_export_required")
    outer = _validate_sealed_outer_manifest(manifest)
    recipient_private_key = _read_x25519_private_key(
        Path(recipient_private_key_file).expanduser()
    )
    database_bytes, observation_hash, recipient_fingerprint = (
        _read_sealed_bundle_database(
            manifest_path,
            manifest_bytes=manifest_bytes,
            outer=outer,
            recipient_private_key=recipient_private_key,
        )
    )

    _assert_target_root_absent(target_root)
    if _path_is_within(target_root, manifest_path.parent):
        raise YuvinStateMigrationError("target_overlaps_export")
    _assert_no_existing_link_components(target_root, "target_root_link_or_reparse_rejected")
    valid_records, valid_creations, valid_transitions, rejections = _read_valid_canonical_records(
        database_bytes
    )
    rejection_hashes = sorted(_rejection_digest(item) for item in rejections)
    receipt = YuvinCanonicalStateMigrationReceiptV1(
        schema_version=MIGRATION_RECEIPT_SCHEMA_VERSION,
        bundle_schema_version=SEALED_BACKUP_SCHEMA_VERSION,
        recipient_public_key_fingerprint=recipient_fingerprint,
        command_id=normalized_command,
        export_observation_hash=observation_hash,
        export_manifest_hash=_sha256_bytes(manifest_bytes),
        created_at_utc=_now_utc(),
        imported_action_count=0 if rejection_hashes else len(valid_records),
        rejected_record_count=len(rejection_hashes),
        rejected_record_digest=_sha256_json(rejection_hashes),
        target_action_state_hash="",
        target_provenance_hash="",
        source_mutation_count=0,
        governance_claim_status="not_claimed" if rejection_hashes else "not_claimed_at_receipt",
        complete_import=not rejection_hashes,
        secret_values="<never emitted>",
    )
    if rejection_hashes:
        return receipt

    target_parent = target_root.parent
    target_parent.mkdir(parents=True, exist_ok=True)
    _assert_existing_directory_no_links(target_parent, "target_parent_link_or_reparse_rejected")
    parent_identity = _path_identity(target_parent)
    stage = target_parent / f".{target_root.name}.import-{secrets.token_hex(12)}"
    stage.mkdir()
    stage_identity = _path_identity(stage)
    owned_stage = _OwnedStage(stage)
    published = False
    try:
        target_database = stage / _ACTION_DB_RELATIVE_PATH
        target_database_bytes = _build_target_database_bytes(
            records=valid_records,
            creations=valid_creations,
            transitions=valid_transitions,
        )
        owned_stage.write_bytes(target_database, target_database_bytes)
        target_hash = _sha256_bytes(target_database_bytes)
        receipt["target_action_state_hash"] = target_hash
        provenance_path = stage / _MIGRATION_PROVENANCE_FILE_NAME
        provenance_bytes = secrets.token_bytes(_MIGRATION_PROVENANCE_BYTES)
        owned_stage.write_bytes(provenance_path, provenance_bytes)
        receipt["target_provenance_hash"] = _sha256_bytes(provenance_bytes)
        receipt_path = stage / MIGRATION_RECEIPT_RELATIVE_PATH
        _require_identity(stage, stage_identity, "target_staging_identity_changed")
        owned_stage.write_json(receipt_path, receipt)
        _require_identity(target_parent, parent_identity, "target_parent_identity_changed")
        _require_identity(stage, stage_identity, "target_staging_identity_changed")
        _assert_target_root_absent(target_root)
        owned_stage.publish(target_root)
        published = True
        expected_stage_inventory = _capture_tree_inventory(target_root)
        _require_identity(target_root, stage_identity, "target_publish_identity_changed")
        if _capture_tree_inventory(target_root) != expected_stage_inventory:
            raise YuvinStateMigrationError("target_publish_inventory_changed")
        return _claim_published_canonical_import(
            target_root,
            receipt=receipt,
            expected_root_identity=stage_identity,
            expected_inventory=expected_stage_inventory,
        )
    finally:
        if not published:
            owned_stage.dispose()


def _build_canonical_projection_database(source_db: Path, target_db: Path) -> None:
    """Create a canonical-only SQLite projection from an ordinary app database."""
    if not source_db.is_file():
        raise YuvinStateMigrationError("canonical_action_database_missing")
    with sqlite3.connect(source_db, timeout=30.0) as source:
        source.row_factory = sqlite3.Row
        source.execute("PRAGMA query_only = ON")
        tables = {
            str(row["name"])
            for row in source.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
        missing = set(_TABLE_COLUMNS) - tables
        if missing:
            raise YuvinStateMigrationError("canonical_action_tables_missing")
        records = source.execute(
            "SELECT " + ", ".join(_TABLE_COLUMNS["action_records_v2"])
            + " FROM action_records_v2 ORDER BY tenant_id, action_id"
        ).fetchall()
        creations = source.execute(
            "SELECT " + ", ".join(_TABLE_COLUMNS["action_creation_commands_v2"])
            + " FROM action_creation_commands_v2 ORDER BY tenant_id, action_id, created_at, command_id"
        ).fetchall()
        transitions = source.execute(
            "SELECT " + ", ".join(_TABLE_COLUMNS["action_transitions_v2"])
            + " FROM action_transitions_v2 ORDER BY tenant_id, action_id, state_version, transition_id"
        ).fetchall()
    with sqlite3.connect(target_db, timeout=30.0) as target:
        target.execute("PRAGMA foreign_keys = ON")
        target.executescript(_TARGET_SCHEMA)
        target.execute("BEGIN")
        target.executemany(
            "INSERT INTO action_records_v2 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            records,
        )
        target.executemany(
            "INSERT INTO action_creation_commands_v2 VALUES (?, ?, ?, ?, ?, ?, ?)",
            creations,
        )
        target.executemany(
            "INSERT INTO action_transitions_v2 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            transitions,
        )
    if target_db.stat().st_size > _MAX_CANONICAL_DATABASE_BYTES:
        raise YuvinStateMigrationError("canonical_action_database_too_large")


def export_canonical_state_projection(
    source_state_root: str | Path,
    *,
    export_root: str | Path,
    command_id: str,
    recipient_public_key_file: str | Path,
    expected_observation_hash: str = "",
) -> YuvinStateBackupReceiptV2:
    """Export an allowlisted canonical projection from an ordinary app state root."""
    source_root = Path(source_state_root).expanduser()
    source_db = source_root / _ACTION_DB_RELATIVE_PATH
    with tempfile.TemporaryDirectory(
        prefix="yuvin-canonical-projection-",
        ignore_cleanup_errors=True,
    ) as temporary:
        projection_root = Path(temporary)
        projection_db = projection_root / _ACTION_DB_RELATIVE_PATH
        _build_canonical_projection_database(source_db, projection_db)
        return export_legacy_state_root(
            projection_root,
            export_root=export_root,
            command_id=command_id,
            recipient_public_key_file=recipient_public_key_file,
            expected_observation_hash=expected_observation_hash,
        )


def export_legacy_state_root(
    source_state_root: str | Path,
    *,
    export_root: str | Path,
    command_id: str,
    recipient_public_key_file: str | Path,
    expected_observation_hash: str = "",
) -> YuvinStateBackupReceiptV2:
    try:
        return _export_legacy_state_root_impl(
            source_state_root,
            export_root=export_root,
            command_id=command_id,
            recipient_public_key_file=recipient_public_key_file,
            expected_observation_hash=expected_observation_hash,
        )
    except YuvinStateMigrationError:
        raise
    except Exception as exc:
        raise YuvinStateMigrationError("state_export_failed") from exc


def import_canonical_state_export(
    export_manifest: str | Path,
    *,
    target_state_root: str | Path,
    command_id: str,
    recipient_private_key_file: str | Path,
) -> YuvinCanonicalStateMigrationReceiptV1:
    """Authenticate and import one sealed v2 state bundle entirely in memory."""

    try:
        return _import_canonical_state_export_impl(
            export_manifest,
            target_state_root=target_state_root,
            command_id=command_id,
            recipient_private_key_file=recipient_private_key_file,
        )
    except YuvinStateMigrationError:
        raise
    except Exception as exc:
        raise YuvinStateMigrationError("state_import_failed") from exc


def _claim_published_canonical_import(
    target_root: Path,
    *,
    receipt: YuvinCanonicalStateMigrationReceiptV1,
    expected_root_identity: tuple[int, int, int],
    expected_inventory: dict[str, tuple[Any, ...]],
) -> YuvinCanonicalStateMigrationReceiptV1:
    """Claim only the target published by this import invocation."""

    _assert_existing_directory_no_links(target_root, "target_claim_root_invalid")
    root_identity = _path_identity(target_root)
    if root_identity != expected_root_identity:
        raise YuvinStateMigrationError("target_claim_root_identity_changed")
    trusted_root, trusted_root_fd = _open_trusted_claim_root(target_root, root_identity)
    try:
        root_observation = classify_state_root(target_root)
        if (
            not root_observation.root_existed
            or root_observation.is_symlink_or_reparse_point
            or root_observation.failure_reason
            or not root_observation.root_identity_hash
        ):
            raise YuvinStateMigrationError("target_claim_root_invalid")
        _require_identity(target_root, root_identity, "target_claim_root_identity_changed")
        target_inventory = (
            _capture_tree_inventory(target_root)
            if os.name == "nt"
            else _capture_trusted_tree_inventory(trusted_root_fd)
        )
        if target_inventory != expected_inventory:
            raise YuvinStateMigrationError("target_claim_provenance_invalid")
    except Exception:
        _close_fd_bounded(trusted_root_fd)
        raise
    receipt_path = target_root / MIGRATION_RECEIPT_RELATIVE_PATH
    database_path = target_root / _ACTION_DB_RELATIVE_PATH
    provenance_path = target_root / _MIGRATION_PROVENANCE_FILE_NAME
    expected_files = {
        _ACTION_DB_RELATIVE_PATH,
        MIGRATION_RECEIPT_RELATIVE_PATH.as_posix(),
        _MIGRATION_PROVENANCE_FILE_NAME,
    }
    actual_files = {
        relative_path
        for relative_path, item in target_inventory.items()
        if item[0] == "file"
    }
    actual_directories = {
        relative_path
        for relative_path, item in target_inventory.items()
        if item[0] == "directory"
    }
    if (
        actual_files != expected_files
        or actual_directories != {"receipts"}
    ):
        _close_fd_bounded(trusted_root_fd)
        raise YuvinStateMigrationError("target_claim_provenance_invalid")

    held_descriptors: list[tuple[Path | None, int]] = []
    try:
        receipt_fd = _open_trusted_regular(
            trusted_root_fd,
            PurePosixPath(MIGRATION_RECEIPT_RELATIVE_PATH.as_posix()),
            windows_path=receipt_path,
        )
        held_descriptors.append((receipt_path if os.name == "nt" else None, receipt_fd))
        database_fd = _open_trusted_regular(
            trusted_root_fd,
            PurePosixPath(_ACTION_DB_RELATIVE_PATH),
            windows_path=database_path,
        )
        held_descriptors.append((database_path if os.name == "nt" else None, database_fd))
        provenance_fd = _open_trusted_regular(
            trusted_root_fd,
            PurePosixPath(_MIGRATION_PROVENANCE_FILE_NAME),
            windows_path=provenance_path,
        )
        held_descriptors.append((provenance_path if os.name == "nt" else None, provenance_fd))
        receipt_bytes = _read_descriptor(receipt_fd, maximum_bytes=_MAX_MANIFEST_BYTES)
        database_bytes = _read_descriptor(
            database_fd,
            maximum_bytes=_MAX_CANONICAL_DATABASE_BYTES + 1,
        )
        provenance_bytes = _read_descriptor(
            provenance_fd,
            maximum_bytes=_MIGRATION_PROVENANCE_BYTES + 1,
        )
        if len(database_bytes) > _MAX_CANONICAL_DATABASE_BYTES:
            raise YuvinStateMigrationError("target_claim_database_invalid")
        if len(provenance_bytes) != _MIGRATION_PROVENANCE_BYTES:
            raise YuvinStateMigrationError("target_claim_provenance_invalid")
        durable_payload = _strict_json_loads(receipt_bytes)
        if (
            not isinstance(durable_payload, dict)
            or frozenset(durable_payload) != _MIGRATION_RECEIPT_KEYS
            or durable_payload.get("schema_version") != MIGRATION_RECEIPT_SCHEMA_VERSION
            or durable_payload.get("bundle_schema_version")
            != SEALED_BACKUP_SCHEMA_VERSION
            or not _HASH_PATTERN.fullmatch(
                str(durable_payload.get("recipient_public_key_fingerprint") or "")
            )
            or not _valid_utc_timestamp(durable_payload.get("created_at_utc"))
            or type(durable_payload.get("imported_action_count")) is not int
            or int(durable_payload["imported_action_count"]) < 0
            or type(durable_payload.get("rejected_record_count")) is not int
            or int(durable_payload["rejected_record_count"]) < 0
            or type(durable_payload.get("source_mutation_count")) is not int
            or type(durable_payload.get("complete_import")) is not bool
            or durable_payload.get("secret_values") != "<never emitted>"
            or not _HASH_PATTERN.fullmatch(
                str(durable_payload.get("target_action_state_hash") or "")
            )
            or not _HASH_PATTERN.fullmatch(
                str(durable_payload.get("target_provenance_hash") or "")
            )
        ):
            raise YuvinStateMigrationError("target_claim_receipt_invalid")
        for field_name in (
            "schema_version",
            "bundle_schema_version",
            "recipient_public_key_fingerprint",
            "command_id",
            "export_observation_hash",
            "export_manifest_hash",
            "imported_action_count",
            "rejected_record_count",
            "rejected_record_digest",
            "source_mutation_count",
            "governance_claim_status",
            "complete_import",
        ):
            if durable_payload.get(field_name) != receipt.get(field_name):
                raise YuvinStateMigrationError("target_claim_receipt_mismatch")
        if durable_payload.get("target_action_state_hash") != _sha256_bytes(database_bytes):
            raise YuvinStateMigrationError("target_claim_database_mismatch")
        if durable_payload.get("target_provenance_hash") != _sha256_bytes(provenance_bytes):
            raise YuvinStateMigrationError("target_claim_provenance_invalid")
        if durable_payload.get("governance_claim_status") != "not_claimed_at_receipt":
            raise YuvinStateMigrationError("target_claim_state_invalid")
        _require_identity(target_root, root_identity, "target_claim_root_identity_changed")
        _require_held_descriptors(held_descriptors)
        if (
            _capture_tree_inventory(target_root)
            if os.name == "nt"
            else _capture_trusted_tree_inventory(trusted_root_fd)
        ) != target_inventory:
            raise YuvinStateMigrationError("target_claim_provenance_invalid")

        durable_receipt = YuvinCanonicalStateMigrationReceiptV1(**durable_payload)
        identity_seed = _migration_claim_identity_seed(
            durable_payload,
            provenance_bytes=provenance_bytes,
            root_identity_hash=root_observation.root_identity_hash,
        )
        store = InstallationProfileStore(
            target_root,
            created_by_release="yuvin-state-migration-v1",
            trusted_io_root=trusted_root,
            trusted_root_identity_hash=root_observation.root_identity_hash,
        )
        _require_identity(target_root, root_identity, "target_claim_root_identity_changed")
        _require_held_descriptors(held_descriptors)
        if (
            _capture_tree_inventory(target_root)
            if os.name == "nt"
            else _capture_trusted_tree_inventory(trusted_root_fd)
        ) != target_inventory:
            raise YuvinStateMigrationError("target_claim_provenance_invalid")
        store.backfill_existing_profile(
            profile_id="governance",
            expected_generation=0,
            actor_kind="operator",
            command_id=str(durable_payload["command_id"]),
            identity_seed=identity_seed,
        )
        _require_identity(target_root, root_identity, "target_claim_root_identity_changed")
        _require_held_descriptors(held_descriptors)
        return durable_receipt
    except YuvinStateMigrationError:
        raise
    except Exception as exc:
        raise YuvinStateMigrationError("governance_claim_failed") from exc
    finally:
        for _path, fd in reversed(held_descriptors):
            try:
                os.close(fd)
            except OSError:
                pass
        _close_fd_bounded(trusted_root_fd)


def _validate_manifest(payload: Any) -> list[dict[str, Any]]:
    if not isinstance(payload, dict) or frozenset(payload) != _MANIFEST_KEYS:
        raise YuvinStateMigrationError("export_manifest_fields_invalid")
    if payload.get("schema_version") != BACKUP_MANIFEST_SCHEMA_VERSION:
        raise YuvinStateMigrationError("export_manifest_schema_invalid")
    _validate_command_id(payload.get("command_id"))
    if not _HASH_PATTERN.fullmatch(str(payload.get("observation_hash") or "")):
        raise YuvinStateMigrationError("export_manifest_observation_invalid")
    if payload.get("source_mutation_count") != 0:
        raise YuvinStateMigrationError("export_manifest_source_mutation_invalid")
    if not _valid_utc_timestamp(payload.get("created_at_utc")):
        raise YuvinStateMigrationError("export_manifest_timestamp_invalid")
    files = payload.get("files")
    if not isinstance(files, list) or len(files) > _MAX_MANIFEST_FILES:
        raise YuvinStateMigrationError("export_manifest_files_invalid")
    normalized: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in files:
        if not isinstance(item, dict) or frozenset(item) != _MANIFEST_FILE_KEYS:
            raise YuvinStateMigrationError("export_manifest_file_fields_invalid")
        relative_path = _validate_relative_path(item.get("relative_path"))
        if relative_path in seen:
            raise YuvinStateMigrationError("export_manifest_duplicate_path")
        sha256 = str(item.get("sha256") or "")
        byte_count = item.get("byte_count")
        if not _HASH_PATTERN.fullmatch(sha256):
            raise YuvinStateMigrationError("export_manifest_file_hash_invalid")
        if type(byte_count) is not int or byte_count < 0:
            raise YuvinStateMigrationError("export_manifest_file_size_invalid")
        seen.add(relative_path)
        normalized.append({"relative_path": relative_path, "sha256": sha256, "byte_count": byte_count})
    if [item["relative_path"] for item in normalized] != sorted(seen):
        raise YuvinStateMigrationError("export_manifest_file_order_invalid")
    return normalized


def _read_valid_canonical_records(
    database: bytes | Path,
) -> tuple[list[tuple[Any, ...]], list[tuple[Any, ...]], list[tuple[Any, ...]], list[dict[str, str]]]:
    rejections: list[dict[str, str]] = []
    database_bytes = (
        bytes(database)
        if isinstance(database, bytes)
        else _read_regular_file(
            database,
            maximum_bytes=_MAX_CANONICAL_DATABASE_BYTES + 1,
        )
    )
    if len(database_bytes) > _MAX_CANONICAL_DATABASE_BYTES:
        raise YuvinStateMigrationError("canonical_action_database_too_large")
    try:
        # SQLite cannot open a prevalidated OS descriptor.  Deserialize the
        # bytes read through our no-follow, identity-checked descriptor into a
        # private in-memory connection, so SQLite never reopens the export path.
        with sqlite3.connect(":memory:", timeout=5.0) as connection:
            connection.deserialize(database_bytes)
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA query_only = ON")
            table_rows = connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name"
            ).fetchall()
            table_names = [str(row["name"]) for row in table_rows]
            if set(_TABLE_COLUMNS) - set(table_names):
                raise YuvinStateMigrationError("canonical_action_tables_missing")
            for table_name in sorted(set(table_names) - set(_TABLE_COLUMNS) - {"sqlite_sequence"}):
                rejections.append({"kind": "unknown_table", "subject": table_name})
            for table_name, expected_columns in _TABLE_COLUMNS.items():
                actual_columns = tuple(
                    str(row["name"])
                    for row in connection.execute(f"PRAGMA table_info({table_name})").fetchall()
                )
                if set(expected_columns) - set(actual_columns):
                    raise YuvinStateMigrationError("canonical_action_table_columns_missing")
                if set(actual_columns) != set(expected_columns):
                    rejections.append({"kind": "unknown_columns", "subject": table_name})
            records = connection.execute(
                "SELECT " + ", ".join(_TABLE_COLUMNS["action_records_v2"])
                + " FROM action_records_v2 ORDER BY tenant_id, action_id"
            ).fetchall()
            creations = connection.execute(
                "SELECT " + ", ".join(_TABLE_COLUMNS["action_creation_commands_v2"])
                + " FROM action_creation_commands_v2 ORDER BY tenant_id, action_id, created_at, command_id"
            ).fetchall()
            transitions = connection.execute(
                "SELECT " + ", ".join(_TABLE_COLUMNS["action_transitions_v2"])
                + " FROM action_transitions_v2 ORDER BY tenant_id, action_id, state_version, transition_id"
            ).fetchall()
    except YuvinStateMigrationError:
        raise
    except sqlite3.Error as exc:
        raise YuvinStateMigrationError("canonical_action_database_invalid") from exc

    creation_index: dict[tuple[str, str], list[sqlite3.Row]] = {}
    transition_index: dict[tuple[str, str], list[sqlite3.Row]] = {}
    for row in creations:
        creation_index.setdefault((str(row["tenant_id"]), str(row["action_id"])), []).append(row)
    for row in transitions:
        transition_index.setdefault((str(row["tenant_id"]), str(row["action_id"])), []).append(row)

    record_keys = [(row["tenant_id"], row["action_id"]) for row in records]
    duplicate_record_keys = {key for key, count in Counter(record_keys).items() if count > 1}
    duplicate_rejections: set[tuple[Any, Any]] = set()
    valid_record_rows: list[tuple[Any, ...]] = []
    valid_creation_rows: list[tuple[Any, ...]] = []
    valid_transition_rows: list[tuple[Any, ...]] = []
    known_keys: set[tuple[str, str]] = set()
    for record in records:
        key = (str(record["tenant_id"]), str(record["action_id"]))
        known_keys.add(key)
        raw_key = (record["tenant_id"], record["action_id"])
        if raw_key in duplicate_record_keys:
            if raw_key not in duplicate_rejections:
                rejections.append(
                    {"kind": "duplicate_action", "subject": _sha256_json(_json_safe_key(raw_key))}
                )
                duplicate_rejections.add(raw_key)
            continue
        action_creations = creation_index.get(key, [])
        action_transitions = transition_index.get(key, [])
        try:
            _validate_action_chain(record, action_creations, action_transitions)
        except (TypeError, ValueError, KeyError, json.JSONDecodeError):
            rejections.append({"kind": "invalid_action", "subject": _sha256_json(list(key))})
            continue
        valid_record_rows.append(_row_tuple(record, _TABLE_COLUMNS["action_records_v2"]))
        valid_creation_rows.extend(
            _row_tuple(row, _TABLE_COLUMNS["action_creation_commands_v2"])
            for row in action_creations
        )
        valid_transition_rows.extend(
            _row_tuple(row, _TABLE_COLUMNS["action_transitions_v2"])
            for row in action_transitions
        )

    for key in sorted((set(creation_index) | set(transition_index)) - known_keys):
        rejections.append({"kind": "orphan_action_evidence", "subject": _sha256_json(list(key))})
    _append_global_evidence_identity_rejections(creations, transitions, rejections)
    return valid_record_rows, valid_creation_rows, valid_transition_rows, rejections


def _validate_action_chain(
    record: sqlite3.Row,
    creations: list[sqlite3.Row],
    transitions: list[sqlite3.Row],
) -> None:
    tenant_id = _validate_identifier(record["tenant_id"], "tenant_id")
    action_id = _validate_identifier(record["action_id"], "action_id")
    if record["schema_version"] != ACTION_LIFECYCLE_V2_SCHEMA_VERSION:
        raise ValueError("record schema invalid")
    if not _valid_utc_timestamp(record["created_at"]) or not _valid_utc_timestamp(record["updated_at"]):
        raise ValueError("record timestamp invalid")
    _required_text(record["identity_json"])
    identity_payload = _strict_json_loads(record["identity_json"])
    if not isinstance(identity_payload, dict) or frozenset(identity_payload) != _IDENTITY_KEYS:
        raise ValueError("identity fields invalid")
    if any(type(value) is not str for value in identity_payload.values()):
        raise ValueError("identity field types invalid")
    if identity_payload["schema_version"] != ACTION_LIFECYCLE_V2_SCHEMA_VERSION:
        raise ValueError("identity schema invalid")
    identity = ActionIdentity(**identity_payload)
    if identity.tenant_id != tenant_id or identity.action_id != action_id:
        raise ValueError("identity binding invalid")
    state = ActionState(str(record["state"]))
    if state not in TERMINAL_ACTION_STATES:
        raise ValueError("terminal state required")
    state_version = _positive_int(record["state_version"])
    if not creations:
        raise ValueError("creation receipt missing")
    event_ids: set[str] = set()
    receipt_ids: set[str] = set()
    command_ids: set[str] = set()
    creation_event_receipts: set[tuple[str, str]] = set()
    for creation in creations:
        if creation["tenant_id"] != tenant_id or creation["action_id"] != action_id:
            raise ValueError("creation binding invalid")
        for field_name in ("command_id", "command_fingerprint", "event_id", "receipt_id"):
            _required_text(creation[field_name])
        if not _valid_utc_timestamp(creation["created_at"]):
            raise ValueError("creation timestamp invalid")
        _add_unique(command_ids, str(creation["command_id"]))
        creation_event_receipts.add((str(creation["event_id"]), str(creation["receipt_id"])))
    if len(creation_event_receipts) != 1:
        raise ValueError("creation replay receipt binding invalid")
    creation_event_id, creation_receipt_id = next(iter(creation_event_receipts))
    event_ids.add(creation_event_id)
    receipt_ids.add(creation_receipt_id)

    current = ActionState.PROPOSED
    expected_version = 1
    for transition in transitions:
        if transition["tenant_id"] != tenant_id or transition["action_id"] != action_id:
            raise ValueError("transition binding invalid")
        if transition["schema_version"] != ACTION_LIFECYCLE_V2_SCHEMA_VERSION:
            raise ValueError("transition schema invalid")
        transition_from = ActionState(str(transition["from_state"]))
        transition_to = ActionState(str(transition["to_state"]))
        row_expected_version = _positive_int(transition["expected_state_version"])
        row_state_version = _positive_int(transition["state_version"])
        if transition_from != current or row_expected_version != expected_version:
            raise ValueError("transition chain gap")
        if row_state_version != row_expected_version + 1:
            raise ValueError("transition version gap")
        if transition_to not in ALLOWED_ACTION_TRANSITIONS_V2.get(transition_from, frozenset()):
            raise ValueError("transition not allowed")
        for field_name in (
            "transition_id", "command_id", "command_actor_principal_id", "reason_code",
            "event_id", "receipt_id",
        ):
            _required_text(transition[field_name])
        if not _valid_utc_timestamp(transition["created_at"]):
            raise ValueError("transition timestamp invalid")
        _required_text(transition["evidence_refs_json"])
        evidence_payload = _strict_json_loads(transition["evidence_refs_json"])
        if not isinstance(evidence_payload, list):
            raise ValueError("transition evidence invalid")
        refs: list[ArtifactRef] = []
        ref_identities: set[str] = set()
        for item in evidence_payload:
            if not isinstance(item, dict) or frozenset(item) != _ARTIFACT_KEYS:
                raise ValueError("artifact fields invalid")
            if any(type(value) is not str for value in item.values()):
                raise ValueError("artifact field types invalid")
            if item["schema_version"] != ACTION_LIFECYCLE_V2_SCHEMA_VERSION:
                raise ValueError("artifact schema invalid")
            ref_identity = _sha256_json(item)
            if ref_identity in ref_identities:
                raise ValueError("duplicate artifact ref")
            ref_identities.add(ref_identity)
            refs.append(ArtifactRef(**item))
        validate_action_transition_v2(
            transition_from,
            transition_to,
            evidence=TransitionEvidence(refs=tuple(refs)),
            tenant_id=tenant_id,
            action_id=action_id,
        )
        _add_unique(command_ids, str(transition["command_id"]))
        _add_unique(event_ids, str(transition["event_id"]))
        _add_unique(receipt_ids, str(transition["receipt_id"]))
        current = transition_to
        expected_version = row_state_version
    if expected_version != state_version or current != state:
        raise ValueError("record terminal state does not match transition chain")
    expected_last_transition = str(transitions[-1]["transition_id"]) if transitions else ""
    if str(record["last_transition_id"] or "") != expected_last_transition:
        raise ValueError("last transition binding invalid")


def _append_global_evidence_identity_rejections(
    creations: list[sqlite3.Row],
    transitions: list[sqlite3.Row],
    rejections: list[dict[str, str]],
) -> None:
    owners: dict[str, dict[str, set[tuple[str, str]]]] = {
        "command_id": {},
        "event_id": {},
        "receipt_id": {},
    }
    for row in [*creations, *transitions]:
        owner = (str(row["tenant_id"]), str(row["action_id"]))
        for field_name, values in owners.items():
            value = str(row[field_name])
            values.setdefault(value, set()).add(owner)
    for field_name in sorted(owners):
        for value, action_owners in sorted(owners[field_name].items()):
            if len(action_owners) < 2:
                continue
            rejections.append(
                {
                    "kind": "globally_reused_evidence_identity",
                    "subject": _sha256_json(
                        {
                            "field": field_name,
                            "value_digest": _sha256_bytes(value.encode("utf-8")),
                        }
                    ),
                }
            )


def _build_target_database_bytes(
    *,
    records: list[tuple[Any, ...]],
    creations: list[tuple[Any, ...]],
    transitions: list[tuple[Any, ...]],
) -> bytes:
    try:
        with sqlite3.connect(":memory:") as connection:
            connection.execute("PRAGMA foreign_keys = ON")
            connection.executescript(_TARGET_SCHEMA)
            connection.executemany(
                "INSERT INTO action_records_v2 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", records
            )
            connection.executemany(
                "INSERT INTO action_creation_commands_v2 VALUES (?, ?, ?, ?, ?, ?, ?)", creations
            )
            connection.executemany(
                "INSERT INTO action_transitions_v2 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                transitions,
            )
            connection.commit()
            database_bytes = connection.serialize()
    except sqlite3.Error as exc:
        raise YuvinStateMigrationError("target_action_database_write_failed") from exc
    return database_bytes


def _enumerate_regular_files(root: Path) -> list[tuple[Path, str]]:
    pending = [root]
    files: list[tuple[Path, str]] = []
    while pending:
        current = pending.pop()
        try:
            entries = list(os.scandir(current))
        except OSError as exc:
            raise YuvinStateMigrationError("source_enumeration_failed") from exc
        for entry in entries:
            path = Path(entry.path)
            try:
                entry_stat = entry.stat(follow_symlinks=False)
            except OSError as exc:
                raise YuvinStateMigrationError("source_entry_unavailable") from exc
            if _is_link_or_reparse(entry_stat):
                raise YuvinStateMigrationError("source_link_or_reparse_rejected")
            if stat.S_ISDIR(entry_stat.st_mode):
                pending.append(path)
            elif stat.S_ISREG(entry_stat.st_mode):
                files.append((path, path.relative_to(root).as_posix()))
            else:
                raise YuvinStateMigrationError("source_non_regular_entry_rejected")
    files.sort(key=lambda item: item[1])
    return files


def _capture_tree_inventory(
    root: Path,
    *,
    link_reason: str = "tree_inventory_link_or_reparse_rejected",
    maximum_file_bytes: int | None = None,
    maximum_total_bytes: int | None = None,
    maximum_entries: int | None = None,
    file_limit_reason: str = "tree_inventory_file_too_large",
    total_limit_reason: str = "tree_inventory_too_large",
) -> dict[str, tuple[Any, ...]]:
    _assert_existing_directory_no_links(root, "tree_inventory_root_invalid")
    pending = [root]
    inventory: dict[str, tuple[Any, ...]] = {}
    total_bytes = 0
    while pending:
        current = pending.pop()
        before_identity = _path_identity(current)
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    path = Path(entry.path)
                    try:
                        # On Windows ``DirEntry.stat`` can report zero device/inode
                        # values while ``Path.lstat`` and an opened descriptor report
                        # the real file identity.  Capture and compare identities
                        # through the same pathname API on both sides of the read.
                        value = path.lstat()
                    except OSError as exc:
                        raise YuvinStateMigrationError(
                            "tree_inventory_entry_unavailable"
                        ) from exc
                    if _is_link_or_reparse(value):
                        raise YuvinStateMigrationError(link_reason)
                    relative = path.relative_to(root).as_posix()
                    if maximum_entries is not None and len(inventory) >= maximum_entries:
                        raise YuvinStateMigrationError(total_limit_reason)
                    identity = _stat_identity(value)
                    if stat.S_ISDIR(value.st_mode):
                        inventory[relative] = ("directory", *identity, "", 0)
                        pending.append(path)
                    elif stat.S_ISREG(value.st_mode):
                        file_hash, byte_count = _hash_regular_file(
                            path,
                            maximum_bytes=maximum_file_bytes,
                            limit_reason=file_limit_reason,
                        )
                        total_bytes += byte_count
                        if (
                            maximum_total_bytes is not None
                            and total_bytes > maximum_total_bytes
                        ):
                            raise YuvinStateMigrationError(total_limit_reason)
                        _require_identity(
                            path,
                            identity,
                            "tree_inventory_file_identity_changed",
                        )
                        inventory[relative] = (
                            "file",
                            *identity,
                            file_hash,
                            byte_count,
                        )
                    else:
                        raise YuvinStateMigrationError(
                            "tree_inventory_non_regular_entry_rejected"
                        )
        except YuvinStateMigrationError:
            raise
        except OSError as exc:
            raise YuvinStateMigrationError("tree_inventory_failed") from exc
        _require_identity(current, before_identity, "tree_inventory_identity_changed")
    return dict(sorted(inventory.items()))


def _capture_tree_metadata(
    root: Path,
    *,
    link_reason: str = "tree_inventory_link_or_reparse_rejected",
    expected_files: set[str] | None = None,
    expected_directories: set[str] | None = None,
    unexpected_reason: str = "tree_inventory_unexpected_entry",
    maximum_entries: int | None = None,
) -> dict[str, tuple[Any, ...]]:
    """Capture identities and sizes without opening or hashing file bodies."""

    _assert_existing_directory_no_links(root, "tree_inventory_root_invalid")
    root_identity = _path_identity(root)
    pending = [root]
    metadata: dict[str, tuple[Any, ...]] = {}
    while pending:
        current = pending.pop()
        _require_identity(root, root_identity, "tree_inventory_identity_changed")
        before_identity = _path_identity(current)
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    path = Path(entry.path)
                    try:
                        value = path.lstat()
                    except OSError as exc:
                        raise YuvinStateMigrationError(
                            "tree_inventory_entry_unavailable"
                        ) from exc
                    if _is_link_or_reparse(value):
                        raise YuvinStateMigrationError(link_reason)
                    relative = path.relative_to(root).as_posix()
                    if stat.S_ISDIR(value.st_mode):
                        if (
                            expected_directories is not None
                            and relative not in expected_directories
                        ):
                            raise YuvinStateMigrationError(unexpected_reason)
                        kind = "directory"
                        pending.append(path)
                    elif stat.S_ISREG(value.st_mode):
                        if expected_files is not None and relative not in expected_files:
                            raise YuvinStateMigrationError(unexpected_reason)
                        kind = "file"
                    else:
                        raise YuvinStateMigrationError(
                            "tree_inventory_non_regular_entry_rejected"
                        )
                    metadata[relative] = (
                        kind,
                        *_stat_identity(value),
                        int(getattr(value, "st_size", 0) or 0),
                        int(getattr(value, "st_mtime_ns", 0) or 0),
                        int(getattr(value, "st_ctime_ns", 0) or 0),
                    )
                    if (
                        maximum_entries is not None
                        and len(metadata) > maximum_entries
                    ):
                        raise YuvinStateMigrationError(unexpected_reason)
        except YuvinStateMigrationError:
            raise
        except OSError as exc:
            raise YuvinStateMigrationError("tree_inventory_failed") from exc
        _require_identity(current, before_identity, "tree_inventory_identity_changed")
        _require_identity(root, root_identity, "tree_inventory_identity_changed")
    _require_identity(root, root_identity, "tree_inventory_identity_changed")
    return dict(sorted(metadata.items()))


def _validate_sealed_source_metadata(
    metadata: dict[str, tuple[Any, ...]],
    *,
    command_id: str,
) -> _SealedExportResourceProjection:
    """Reject source work that cannot fit the sealed v2 resource envelope."""

    file_count = sum(1 for item in metadata.values() if item[0] == "file")
    if file_count > _MAX_MANIFEST_FILES:
        raise YuvinStateMigrationError("sealed_export_bundle_too_large")
    ciphertext_total = 0
    empty_index = {
        "schema_version": SEALED_BACKUP_INDEX_SCHEMA_VERSION,
        "command_id": command_id,
        "source_observation_hash": "sha256:" + "0" * 64,
        "files": [],
        "source_mutation_count": 0,
    }
    index_plaintext_bytes = _canonical_json_byte_count(empty_index)
    if index_plaintext_bytes > _MAX_MANIFEST_BYTES:
        raise YuvinStateMigrationError("sealed_export_index_invalid")
    file_items = (
        (relative_path, item)
        for relative_path, item in metadata.items()
        if item[0] == "file"
    )
    for file_index, (relative_path, item) in enumerate(file_items):
        plaintext_bytes = int(item[4])
        if plaintext_bytes > _MAX_SEALED_PAYLOAD_PLAINTEXT_BYTES:
            raise YuvinStateMigrationError("sealed_export_payload_too_large")
        ciphertext_total += (
            plaintext_bytes
            + _SEALED_PAYLOAD_NONCE_BYTES
            + _SEALED_STAGE_TAG_BYTES
        )
        if ciphertext_total > _MAX_SEALED_BUNDLE_CIPHERTEXT_BYTES:
            raise YuvinStateMigrationError("sealed_export_bundle_too_large")
        projected_record = {
            "relative_path": relative_path,
            "plaintext_sha256": "sha256:" + "0" * 64,
            "plaintext_byte_count": plaintext_bytes,
            "payload_id": "0" * 32,
        }
        if file_index:
            index_plaintext_bytes += 1
        index_plaintext_bytes += _canonical_json_byte_count(projected_record)
        if index_plaintext_bytes > _MAX_MANIFEST_BYTES:
            raise YuvinStateMigrationError("sealed_export_index_invalid")
    ciphertext_total += (
        index_plaintext_bytes
        + _SEALED_PAYLOAD_NONCE_BYTES
        + _SEALED_STAGE_TAG_BYTES
    )
    if ciphertext_total > _MAX_SEALED_BUNDLE_CIPHERTEXT_BYTES:
        raise YuvinStateMigrationError("sealed_export_bundle_too_large")
    return _SealedExportResourceProjection(
        index_plaintext_bytes=index_plaintext_bytes,
        ciphertext_total_bytes=ciphertext_total,
    )


def _capture_trusted_tree_inventory(root_fd: int) -> dict[str, tuple[Any, ...]]:
    """Inventory a POSIX tree without resolving its original pathname."""

    inventory: dict[str, tuple[Any, ...]] = {}
    pending: list[tuple[int, PurePosixPath]] = [(os.dup(root_fd), PurePosixPath("."))]
    try:
        while pending:
            directory_fd, relative_root = pending.pop()
            try:
                names = sorted(os.listdir(directory_fd))
                for name in names:
                    value = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
                    if _is_link_or_reparse(value):
                        raise YuvinStateMigrationError(
                            "tree_inventory_link_or_reparse_rejected"
                        )
                    relative = (
                        PurePosixPath(name)
                        if relative_root.as_posix() == "."
                        else relative_root / name
                    )
                    if stat.S_ISDIR(value.st_mode):
                        flags = os.O_RDONLY | int(getattr(os, "O_DIRECTORY", 0))
                        flags |= int(getattr(os, "O_NOFOLLOW", 0))
                        child_fd = os.open(name, flags, dir_fd=directory_fd)
                        if _stat_identity(os.fstat(child_fd)) != _stat_identity(value):
                            os.close(child_fd)
                            raise YuvinStateMigrationError(
                                "tree_inventory_identity_changed"
                            )
                        inventory[relative.as_posix()] = (
                            "directory",
                            *_stat_identity(value),
                            "",
                            0,
                        )
                        pending.append((child_fd, relative))
                    elif stat.S_ISREG(value.st_mode):
                        flags = os.O_RDONLY | int(getattr(os, "O_NOFOLLOW", 0))
                        file_fd = os.open(name, flags, dir_fd=directory_fd)
                        try:
                            if _stat_identity(os.fstat(file_fd)) != _stat_identity(value):
                                raise YuvinStateMigrationError(
                                    "tree_inventory_file_identity_changed"
                                )
                            payload = _read_descriptor(
                                file_fd,
                                maximum_bytes=_MAX_CANONICAL_DATABASE_BYTES + 1,
                            )
                        finally:
                            os.close(file_fd)
                        inventory[relative.as_posix()] = (
                            "file",
                            *_stat_identity(value),
                            _sha256_bytes(payload),
                            len(payload),
                        )
                    else:
                        raise YuvinStateMigrationError(
                            "tree_inventory_non_regular_entry_rejected"
                        )
            finally:
                os.close(directory_fd)
    finally:
        for directory_fd, _relative in pending:
            _close_fd_bounded(directory_fd)
    return dict(sorted(inventory.items()))


def _hash_regular_file(
    path: Path,
    *,
    maximum_bytes: int | None = None,
    limit_reason: str = "file_too_large",
) -> tuple[str, int]:
    fd = _open_regular_readonly(path)
    digest = hashlib.sha256()
    byte_count = 0
    try:
        while True:
            read_size = _READ_CHUNK_SIZE
            if maximum_bytes is not None:
                read_size = min(read_size, maximum_bytes - byte_count + 1)
            chunk = os.read(fd, read_size)
            if not chunk:
                break
            digest.update(chunk)
            byte_count += len(chunk)
            if maximum_bytes is not None and byte_count > maximum_bytes:
                raise YuvinStateMigrationError(limit_reason)
    except OSError as exc:
        raise YuvinStateMigrationError("file_hash_failed") from exc
    finally:
        os.close(fd)
    return "sha256:" + digest.hexdigest(), byte_count


def _read_regular_file(path: Path, *, maximum_bytes: int) -> bytes:
    fd = _open_regular_readonly(path)
    chunks: list[bytes] = []
    byte_count = 0
    try:
        while True:
            chunk = os.read(fd, min(_READ_CHUNK_SIZE, maximum_bytes - byte_count + 1))
            if not chunk:
                break
            chunks.append(chunk)
            byte_count += len(chunk)
            if byte_count > maximum_bytes:
                break
    except OSError as exc:
        raise YuvinStateMigrationError("regular_file_read_failed") from exc
    finally:
        os.close(fd)
    return b"".join(chunks)


def _read_descriptor(fd: int, *, maximum_bytes: int) -> bytes:
    chunks: list[bytes] = []
    byte_count = 0
    try:
        os.lseek(fd, 0, os.SEEK_SET)
        while True:
            chunk = os.read(fd, min(_READ_CHUNK_SIZE, maximum_bytes - byte_count + 1))
            if not chunk:
                break
            chunks.append(chunk)
            byte_count += len(chunk)
            if byte_count > maximum_bytes:
                break
    except OSError as exc:
        raise YuvinStateMigrationError("regular_file_read_failed") from exc
    return b"".join(chunks)


def _require_held_descriptors(descriptors: list[tuple[Path | None, int]]) -> None:
    for path, fd in descriptors:
        try:
            opened_identity = _stat_identity(os.fstat(fd))
        except OSError as exc:
            raise YuvinStateMigrationError("target_claim_descriptor_invalid") from exc
        if path is not None:
            _require_identity(path, opened_identity, "target_claim_descriptor_identity_changed")


def _open_regular_readonly(path: Path) -> int:
    flags = os.O_RDONLY | int(getattr(os, "O_BINARY", 0)) | int(getattr(os, "O_NOFOLLOW", 0))
    try:
        component_identities = _capture_component_identities(path.parent)
        before = path.lstat()
        if _is_link_or_reparse(before) or not stat.S_ISREG(before.st_mode):
            raise YuvinStateMigrationError("regular_file_required")
        fd = os.open(path, flags)
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode) or not _same_file_identity(before, opened):
            os.close(fd)
            raise YuvinStateMigrationError("file_identity_changed")
        if _capture_component_identities(path.parent) != component_identities:
            os.close(fd)
            raise YuvinStateMigrationError("file_ancestor_identity_changed")
        return fd
    except YuvinStateMigrationError:
        raise
    except OSError as exc:
        raise YuvinStateMigrationError("regular_file_unavailable") from exc


def _assert_existing_directory_no_links(path: Path, reason_code: str) -> None:
    _assert_no_existing_link_components(path, reason_code)
    try:
        value = path.lstat()
    except OSError as exc:
        raise YuvinStateMigrationError(reason_code) from exc
    if _is_link_or_reparse(value) or not stat.S_ISDIR(value.st_mode):
        raise YuvinStateMigrationError(reason_code)


def _assert_existing_regular_file_no_links(path: Path, reason_code: str) -> None:
    _assert_no_existing_link_components(path, reason_code)
    try:
        value = path.lstat()
    except OSError as exc:
        raise YuvinStateMigrationError(reason_code) from exc
    if _is_link_or_reparse(value) or not stat.S_ISREG(value.st_mode):
        raise YuvinStateMigrationError(reason_code)


def _assert_target_root_absent(path: Path) -> None:
    """Require lexical absence without opening or authenticating target content."""

    try:
        path.lstat()
    except FileNotFoundError:
        return
    except OSError as exc:
        raise YuvinStateMigrationError("target_state_root_unavailable") from exc
    raise YuvinStateMigrationError("target_state_root_exists")


def _assert_no_existing_link_components(path: Path, reason_code: str) -> None:
    absolute = Path(os.path.abspath(os.fspath(path)))
    current = Path(absolute.anchor)
    relative_parts = absolute.parts[1:] if absolute.anchor else absolute.parts
    for part in relative_parts:
        current = current / part
        try:
            value = current.lstat()
        except FileNotFoundError:
            break
        except OSError as exc:
            raise YuvinStateMigrationError(reason_code) from exc
        if _is_link_or_reparse(value):
            raise YuvinStateMigrationError(reason_code)


def _capture_component_identities(path: Path) -> tuple[tuple[str, tuple[int, int, int]], ...]:
    absolute = Path(os.path.abspath(os.fspath(path)))
    current = Path(absolute.anchor)
    relative_parts = absolute.parts[1:] if absolute.anchor else absolute.parts
    captured: list[tuple[str, tuple[int, int, int]]] = []
    for part in relative_parts:
        current = current / part
        try:
            value = current.lstat()
        except OSError as exc:
            raise YuvinStateMigrationError("path_component_unavailable") from exc
        if _is_link_or_reparse(value):
            raise YuvinStateMigrationError("path_component_link_or_reparse_rejected")
        captured.append((os.path.normcase(os.path.abspath(current)), _stat_identity(value)))
    return tuple(captured)


def _stat_identity(value: os.stat_result) -> tuple[int, int, int]:
    return (
        int(getattr(value, "st_dev", 0) or 0),
        int(getattr(value, "st_ino", 0) or 0),
        int(getattr(value, "st_mode", 0) or 0),
    )


def _path_identity(path: Path) -> tuple[int, int, int]:
    try:
        value = path.lstat()
    except OSError as exc:
        raise YuvinStateMigrationError("path_identity_unavailable") from exc
    if _is_link_or_reparse(value):
        raise YuvinStateMigrationError("path_identity_link_or_reparse_rejected")
    return _stat_identity(value)


def _require_identity(
    path: Path,
    expected: tuple[int, int, int],
    reason_code: str,
) -> None:
    if _path_identity(path) != expected:
        raise YuvinStateMigrationError(reason_code)


def _is_link_or_reparse(value: os.stat_result) -> bool:
    if stat.S_ISLNK(value.st_mode):
        return True
    attributes = int(getattr(value, "st_file_attributes", 0) or 0)
    reparse = int(getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0) or 0)
    return bool(reparse and attributes & reparse)


def _same_file_identity(first: os.stat_result, second: os.stat_result) -> bool:
    return bool(
        int(getattr(first, "st_dev", 0) or 0) == int(getattr(second, "st_dev", 0) or 0)
        and int(getattr(first, "st_ino", 0) or 0) == int(getattr(second, "st_ino", 0) or 0)
    )


def _path_is_within(candidate: Path, parent: Path) -> bool:
    candidate_text = os.path.normcase(os.path.abspath(os.fspath(candidate)))
    parent_text = os.path.normcase(os.path.abspath(os.fspath(parent)))
    try:
        return os.path.commonpath((candidate_text, parent_text)) == parent_text
    except ValueError:
        return False


def _validate_relative_path(value: Any) -> str:
    if not isinstance(value, str) or not value or "\\" in value:
        raise YuvinStateMigrationError("manifest_relative_path_invalid")
    candidate = PurePosixPath(value)
    if candidate.is_absolute() or any(part in {"", ".", ".."} for part in candidate.parts):
        raise YuvinStateMigrationError("manifest_relative_path_invalid")
    if candidate.as_posix() != value:
        raise YuvinStateMigrationError("manifest_relative_path_invalid")
    return value


def _validate_command_id(value: Any) -> str:
    if type(value) is not str:
        raise YuvinStateMigrationError("command_id_invalid")
    normalized = value.strip()
    if not _COMMAND_PATTERN.fullmatch(normalized):
        raise YuvinStateMigrationError("command_id_invalid")
    return normalized


def _validate_identifier(value: Any, field_name: str) -> str:
    if type(value) is not str:
        raise ValueError(f"{field_name} invalid")
    normalized = value
    if not _IDENTIFIER_PATTERN.fullmatch(normalized):
        raise ValueError(f"{field_name} invalid")
    return normalized


def _positive_int(value: Any) -> int:
    if type(value) is not int or value < 1:
        raise ValueError("positive integer required")
    return value


def _required_text(value: Any) -> str:
    if type(value) is not str or not value.strip():
        raise ValueError("nonempty text required")
    return value


def _add_unique(values: set[str], value: str) -> None:
    if value in values:
        raise ValueError("event chain identity reused")
    values.add(value)


def _valid_utc_timestamp(value: Any) -> bool:
    if not isinstance(value, str) or not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z",
        value,
    ):
        return False
    try:
        parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return False
    return parsed.strftime("%Y-%m-%dT%H:%M:%SZ") == value


def _row_tuple(row: sqlite3.Row, columns: tuple[str, ...]) -> tuple[Any, ...]:
    return tuple(row[column] for column in columns)


def _strict_json_loads(value: Any) -> Any:
    if type(value) not in {str, bytes}:
        raise ValueError("JSON text required")

    def reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, item in pairs:
            if key in result:
                raise ValueError("duplicate JSON field")
            result[key] = item
        return result

    return json.loads(value, object_pairs_hook=reject_duplicate_keys)


def _canonical_json_byte_count(payload: Any) -> int:
    encoder = json.JSONEncoder(
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return sum(len(chunk.encode("ascii")) for chunk in encoder.iterencode(payload))


def _encode_canonical_json_capped(
    payload: Any,
    *,
    maximum_bytes: int,
    reason_code: str,
) -> bytes:
    """Encode canonical JSON without ever accumulating more than the cap."""

    encoder = json.JSONEncoder(
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    byte_count = 0
    with io.BytesIO() as output:
        for chunk in encoder.iterencode(payload):
            encoded = chunk.encode("ascii")
            byte_count += len(encoded)
            if byte_count > maximum_bytes:
                raise YuvinStateMigrationError(reason_code)
            output.write(encoded)
        return output.getvalue()


def _json_safe_key(value: tuple[Any, Any]) -> list[dict[str, str]]:
    return [
        {"type": type(item).__name__, "digest": _sha256_bytes(repr(item).encode("utf-8"))}
        for item in value
    ]


def _rejection_digest(payload: dict[str, str]) -> str:
    return _sha256_json({"kind": payload["kind"], "subject": payload["subject"]})


def _sha256_json(payload: Any) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return _sha256_bytes(encoded)


def _sha256_bytes(payload: bytes) -> str:
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def _now_utc() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


__all__ = [
    "BACKUP_MANIFEST_SCHEMA_VERSION",
    "BACKUP_RECEIPT_SCHEMA_VERSION",
    "SEALED_BACKUP_SCHEMA_VERSION",
    "SEALED_BACKUP_RECEIPT_SCHEMA_VERSION",
    "MIGRATION_RECEIPT_SCHEMA_VERSION",
    "YuvinCanonicalStateMigrationReceiptV1",
    "YuvinLegacyStateMigrationRequired",
    "YuvinStateBackupReceiptV1",
    "YuvinStateBackupReceiptV2",
    "YuvinStateMigrationError",
    "export_canonical_state_projection",
    "export_legacy_state_root",
    "import_canonical_state_export",
]
