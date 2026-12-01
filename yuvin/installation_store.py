"""Durable SQLite installation profile registry for Phase 7."""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import sqlite3
import stat
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from yuvin.bootstrap_authority import (
    BOOTSTRAP_AUTHORITY_GENERATION,
    BootstrapAuthorityError,
    BootstrapAuthorityStore,
)
from yuvin.installation_profile import (
    INSTALLATION_PROFILE_SCHEMA_VERSION,
    InstallationProfileRecord,
    hash_public_identifier,
)
from yuvin.profiles import resolve_sole_profile
from yuvin.state_root_markers import (
    INSTALLATION_BINDING_MARKER,
    INSTALLATION_BINDING_STAGED_MARKER,
    INSTALLATION_BOOTSTRAP_INTENT_MARKER,
    INSTALLATION_CLAIM_LOCK,
    INSTALLATION_PROFILE_DB,
    internal_control_entry_names,
)


INSTALLATION_STORE_SCHEMA_VERSION = "yuvin.installation_store.v1"
INSTALLATION_IDENTITY_SCHEMA_VERSION = "yuvin.installation_identity.v3"
INSTALLATION_BINDING_SCHEMA_VERSION = "yuvin.installation_binding.v3"
INSTALLATION_BOOTSTRAP_INTENT_SCHEMA_VERSION = "yuvin.installation_bootstrap_intent.v3"

ALLOWED_REASON_CODES = frozenset(
    {
        "new_install_default",
        "existing_profile_backfill",
        "operator_explicit_migration",
        "operator_explicit_rollback",
        "release_emergency_rollback",
    }
)


class InstallationProfileStoreError(RuntimeError):
    """Raised when profile storage is unavailable, corrupt, or stale."""


@dataclass(frozen=True)
class InstallationProfileStatus:
    installation_id_hash: str
    current: InstallationProfileRecord | None
    generation: int
    event_count: int
    chain_valid: bool
    failure_reason: str = ""
    schema_version: str = INSTALLATION_STORE_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "installation_id_hash": self.installation_id_hash,
            "current_profile_id": self.current.profile_id if self.current else None,
            "generation": self.generation,
            "event_count": self.event_count,
            "chain_valid": self.chain_valid,
            "failure_reason": self.failure_reason,
        }


class InstallationProfileStore:
    def __init__(
        self,
        state_root: str | Path,
        *,
        created_by_release: str = "unknown",
        timeout_s: float = 5.0,
        clock: Any | None = None,
        trusted_io_root: str | Path | None = None,
        trusted_root_identity_hash: str = "",
    ) -> None:
        self.state_root = Path(state_root).expanduser()
        self._io_state_root = (
            Path(trusted_io_root)
            if trusted_io_root is not None
            else self.state_root
        )
        self._trusted_root_identity_hash = str(trusted_root_identity_hash or "").strip()
        self._trusted_io_enabled = trusted_io_root is not None
        if trusted_io_root is not None and not self._trusted_root_identity_hash:
            raise InstallationProfileStoreError("trusted state root identity is required")
        self._logical_db_path = self.state_root / INSTALLATION_PROFILE_DB
        self.db_path = self._io_state_root / INSTALLATION_PROFILE_DB
        self.bootstrap_intent_marker_path = (
            self._io_state_root / INSTALLATION_BOOTSTRAP_INTENT_MARKER
        )
        self.binding_marker_path = self._io_state_root / INSTALLATION_BINDING_MARKER
        self.staged_binding_marker_path = (
            self._io_state_root / INSTALLATION_BINDING_STAGED_MARKER
        )
        self.bootstrap_authority = BootstrapAuthorityStore(self.state_root)
        self.created_by_release = str(created_by_release or "unknown")
        self.timeout_s = float(timeout_s)
        self._clock = clock

    def status(self, *, expected_root_identity_hash: str = "") -> InstallationProfileStatus:
        try:
            expected_identity = self._expected_root_identity_hash(expected_root_identity_hash)
            identity, events = self._read_identity_and_events(expected_root_identity_hash=expected_identity)
            current = self._record_from_event(identity, events[-1]) if events else None
            return InstallationProfileStatus(
                installation_id_hash=hash_public_identifier(identity["installation_id"]),
                current=current,
                generation=_bounded_schema_int(events[-1]["generation"]) if events else 0,
                event_count=len(events),
                chain_valid=True,
            )
        except InstallationProfileStoreError as exc:
            return InstallationProfileStatus(
                installation_id_hash="",
                current=None,
                generation=0,
                event_count=0,
                chain_valid=False,
                failure_reason=str(exc),
            )
        except Exception:
            return InstallationProfileStatus(
                installation_id_hash="",
                current=None,
                generation=0,
                event_count=0,
                chain_valid=False,
                failure_reason="installation profile state is invalid",
            )

    def current_profile(self) -> InstallationProfileRecord | None:
        status = self.status()
        if not status.chain_valid:
            raise InstallationProfileStoreError(status.failure_reason)
        return status.current

    def bootstrap_recovery_possible(self, *, expected_root_identity_hash: str = "") -> bool:
        if not self.state_root.exists():
            return True
        if not self.state_root.is_dir():
            return False
        expected_identity = self._expected_root_identity_hash(expected_root_identity_hash)
        if not expected_identity:
            return False
        control = internal_control_entry_names()
        try:
            entries = list(self.state_root.iterdir())
        except OSError:
            return False
        if any(entry.name not in control for entry in entries):
            return False
        try:
            intent = self._valid_bootstrap_intent_or_none(expected_root_identity_hash=expected_identity)
        except Exception:
            return False
        if not self.db_path.exists():
            return intent is not None or not self._has_bootstrap_artifacts()
        try:
            with self._readonly_connection() as conn:
                if not self._schema_ready(conn):
                    return intent is not None
                identity = self._identity_row(conn)
                if identity is None:
                    return intent is not None
                if intent is not None:
                    self._validate_bootstrap_intent_matches_identity(
                        intent,
                        identity,
                        expected_root_identity_hash=expected_identity,
                    )
                events = self._event_rows(conn, identity["installation_id"])
                if not events:
                    return intent is not None
                self._validate_event_chain(identity, events)
                if self.binding_marker_path.exists():
                    self._validate_binding(identity, expected_root_identity_hash=expected_identity)
                    return False
                if intent is None:
                    return False
                if self.staged_binding_marker_path.exists():
                    staged = self._read_marker(self.staged_binding_marker_path)
                    self._validate_binding_marker(
                        staged,
                        identity,
                        marker_kind="staged",
                        expected_root_identity_hash=expected_identity,
                    )
                    return True
                return False
        except InstallationProfileStoreError:
            return False

    def bootstrap_new_install(
        self,
        *,
        profile_id: str = "governance",
        reason_code: str = "new_install_default",
        actor_kind: str = "release",
        actor_id: str = "",
        command_id: str = "",
        crash_after: str = "",
        expected_root_identity_hash: str = "",
    ) -> InstallationProfileRecord:
        profile_id = resolve_sole_profile(profile_id)
        self.state_root.mkdir(parents=True, exist_ok=True)
        expected_identity = self._expected_root_identity_hash(expected_root_identity_hash)
        if not expected_identity:
            raise InstallationProfileStoreError("state root identity is unavailable")
        try:
            intent = self._valid_bootstrap_intent_or_none(expected_root_identity_hash=expected_identity)
        except InstallationProfileStoreError as exc:
            raise InstallationProfileStoreError("invalid bootstrap recovery marker") from exc
        if intent is None and self._has_bootstrap_artifacts():
            existing = self.status(expected_root_identity_hash=expected_identity)
            if existing.chain_valid and existing.current is not None:
                return existing.current
            raise InstallationProfileStoreError("bootstrap recovery marker is missing")
        identity_seed = (
            self._identity_from_bootstrap_intent(intent)
            if intent is not None
            else self._new_identity(expected_root_identity_hash=expected_identity)
        )
        if intent is None:
            self._stage_bootstrap_intent(identity_seed)
            intent = self._read_bootstrap_intent(expected_root_identity_hash=expected_identity)
        self._ensure_schema_durable()
        if crash_after == "after_schema":
            raise InstallationProfileStoreError("injected crash after schema")
        with self._managed_connection() as conn:
            self._begin_immediate(conn)
            identity = self._identity_row(conn)
            identity_exists = identity is not None
            if identity_exists:
                self._validate_bootstrap_intent_matches_identity(
                    intent,
                    identity,
                    expected_root_identity_hash=expected_identity,
                )
                events = self._event_rows(conn, identity["installation_id"])
                if events:
                    self._recover_or_validate_binding(identity, expected_root_identity_hash=expected_identity)
                    conn.commit()
                    self._clear_bootstrap_intent_marker()
                    return self._record_from_event(identity, events[-1])
            else:
                identity = identity_seed
            self._assert_no_non_control_entries()
            if not identity_exists:
                self._stage_binding_marker(identity)
                if crash_after == "after_staged_marker":
                    raise InstallationProfileStoreError("injected crash after staged marker")
                self._insert_identity(conn, identity)
                if crash_after == "after_identity_before_event":
                    raise InstallationProfileStoreError("injected crash after identity")
            else:
                self._stage_binding_marker(identity)
            record = self._append_event(
                conn,
                identity=identity,
                profile_id=profile_id,
                reason_code=reason_code,
                actor_kind=actor_kind,
                actor_id=actor_id,
                command_id=command_id,
                expected_generation=0,
                previous_profile_id=None,
                previous_event_hash=None,
            )
            if crash_after == "after_event_before_commit":
                raise InstallationProfileStoreError("injected crash after event")
            conn.commit()
            if crash_after == "after_commit_before_publish_marker":
                raise InstallationProfileStoreError("injected crash after commit")
            self._publish_binding_marker(identity)
            self._clear_bootstrap_intent_marker()
            return record

    def backfill_existing_profile(
        self,
        *,
        profile_id: str,
        expected_generation: int,
        actor_kind: str = "operator",
        actor_id: str = "",
        command_id: str = "",
        identity_seed: dict[str, str] | None = None,
    ) -> InstallationProfileRecord:
        profile_id = resolve_sole_profile(profile_id)
        if int(expected_generation) != 0:
            raise InstallationProfileStoreError("existing profile backfill must start at generation 0")
        if self._io_state_root == self.state_root:
            self.state_root.mkdir(parents=True, exist_ok=True)
        elif not self._io_state_root.is_dir():
            raise InstallationProfileStoreError("trusted state root is unavailable")
        expected_identity = self._expected_root_identity_hash(
            self._trusted_root_identity_hash
        )
        seeded_identity = self._new_identity(
            expected_root_identity_hash=expected_identity,
            identity_seed=identity_seed,
        )
        if self.staged_binding_marker_path.exists():
            self._validate_binding_marker(
                self._read_marker(self.staged_binding_marker_path),
                seeded_identity,
                marker_kind="staged",
                expected_root_identity_hash=expected_identity,
            )
        elif not self.binding_marker_path.exists():
            self._stage_binding_marker(seeded_identity)
        if self.db_path.exists():
            self._validate_backfill_retry_database(
                seeded_identity,
                command_id=command_id,
            )
        self._ensure_schema_durable()
        with self._managed_connection() as conn:
            self._begin_immediate(conn)
            identity = self._identity_row(conn)
            if identity is None:
                identity = seeded_identity
                self._insert_identity(conn, identity)
            else:
                if identity["installation_id"] != seeded_identity["installation_id"]:
                    raise InstallationProfileStoreError("installation identity mismatch")
                if self.binding_marker_path.exists():
                    self._validate_binding(
                        identity,
                        expected_root_identity_hash=expected_identity,
                    )
                else:
                    self._validate_binding_marker(
                        self._read_marker(self.staged_binding_marker_path),
                        identity,
                        marker_kind="staged",
                        expected_root_identity_hash=expected_identity,
                    )
            events = self._event_rows(conn, identity["installation_id"])
            self._validate_event_chain(identity, events)
            if command_id:
                existing = self._event_by_command_id(conn, command_id)
                if existing is not None:
                    conn.commit()
                    if not self.binding_marker_path.exists():
                        self._publish_binding_marker(identity)
                    return self._record_from_event(identity, existing)
            if events:
                raise InstallationProfileStoreError("installation profile already has events")
            record = self._append_event(
                conn,
                identity=identity,
                profile_id=profile_id,
                reason_code="existing_profile_backfill",
                actor_kind=actor_kind,
                actor_id=actor_id,
                command_id=command_id,
                expected_generation=0,
                previous_profile_id=None,
                previous_event_hash=None,
            )
            conn.commit()
            self._publish_binding_marker(identity)
            return record

    def record_profile_event(
        self,
        *,
        profile_id: str,
        reason_code: str,
        expected_generation: int,
        actor_kind: str = "operator",
        actor_id: str = "",
        command_id: str = "",
    ) -> InstallationProfileRecord:
        profile_id = resolve_sole_profile(profile_id)
        if reason_code not in ALLOWED_REASON_CODES:
            raise InstallationProfileStoreError(f"unsupported profile reason: {reason_code}")
        self._ensure_schema_durable()
        with self._managed_connection() as conn:
            self._begin_immediate(conn)
            identity = self._identity_row(conn)
            if identity is None:
                raise InstallationProfileStoreError("installation identity is missing")
            self._validate_binding(identity)
            events = self._event_rows(conn, identity["installation_id"])
            self._validate_event_chain(identity, events)
            if command_id:
                existing = self._event_by_command_id(conn, command_id)
                if existing is not None:
                    conn.commit()
                    return self._record_from_event(identity, existing)
            current_generation = _bounded_schema_int(events[-1]["generation"]) if events else 0
            if int(expected_generation) != current_generation:
                raise InstallationProfileStoreError(
                    f"stale profile generation: expected {expected_generation}, current {current_generation}"
                )
            previous = events[-1] if events else None
            record = self._append_event(
                conn,
                identity=identity,
                profile_id=profile_id,
                reason_code=reason_code,
                actor_kind=actor_kind,
                actor_id=actor_id,
                command_id=command_id,
                expected_generation=current_generation,
                previous_profile_id=str(previous["profile_id"]) if previous else None,
                previous_event_hash=str(previous["event_hash"]) if previous else None,
            )
            conn.commit()
            return record

    def _connect(self) -> sqlite3.Connection:
        if self._io_state_root == self.state_root:
            self.state_root.mkdir(parents=True, exist_ok=True)
        elif not self._io_state_root.is_dir():
            raise InstallationProfileStoreError("trusted state root is unavailable")
        conn = sqlite3.connect(str(self.db_path), timeout=self.timeout_s, isolation_level=None)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute(f"PRAGMA busy_timeout={int(self.timeout_s * 1000)}")
            return conn
        except Exception:
            conn.close()
            raise

    def _connect_readonly(self) -> sqlite3.Connection:
        if not self.db_path.exists():
            raise InstallationProfileStoreError("installation profile database is missing")
        uri = (
            f"file:{self.db_path.as_posix()}?mode=ro"
            if self._trusted_root_identity_hash
            else self.db_path.resolve().as_uri() + "?mode=ro"
        )
        try:
            conn = sqlite3.connect(uri, timeout=self.timeout_s, isolation_level=None, uri=True)
        except sqlite3.DatabaseError as exc:
            raise InstallationProfileStoreError(f"installation profile database is unreadable: {type(exc).__name__}") from exc
        try:
            conn.row_factory = sqlite3.Row
            conn.execute(f"PRAGMA busy_timeout={int(self.timeout_s * 1000)}")
            return conn
        except Exception:
            conn.close()
            raise

    @contextmanager
    def _managed_connection(self):
        conn = self._connect()
        try:
            yield conn
        except Exception:
            try:
                conn.rollback()
            finally:
                conn.close()
            raise
        else:
            conn.close()

    @contextmanager
    def _readonly_connection(self):
        conn = self._connect_readonly()
        try:
            yield conn
        except sqlite3.DatabaseError as exc:
            raise InstallationProfileStoreError(
                f"installation profile database is unreadable: {type(exc).__name__}"
            ) from exc
        finally:
            conn.close()

    def _begin_immediate(self, conn: sqlite3.Connection) -> None:
        conn.execute("BEGIN IMMEDIATE")

    def _ensure_schema_durable(self) -> None:
        with self._managed_connection() as conn:
            self._ensure_schema(conn)

    def _ensure_schema(self, conn: sqlite3.Connection) -> None:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS installation_identity (
                singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
                installation_id TEXT NOT NULL UNIQUE,
                binding_nonce_hash TEXT NOT NULL,
                state_root_location_hash TEXT NOT NULL,
                state_root_identity_hash TEXT NOT NULL,
                bootstrap_authority_record_id TEXT NOT NULL,
                authority_generation INTEGER NOT NULL,
                created_at_utc TEXT NOT NULL,
                created_by_release TEXT NOT NULL,
                schema_version TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS installation_profile_events (
                event_id TEXT PRIMARY KEY,
                installation_id TEXT NOT NULL,
                generation INTEGER NOT NULL,
                previous_profile_id TEXT,
                profile_id TEXT NOT NULL,
                reason_code TEXT NOT NULL,
                actor_kind TEXT NOT NULL,
                actor_id_hash TEXT,
                command_id TEXT UNIQUE,
                expected_generation INTEGER NOT NULL,
                created_at_utc TEXT NOT NULL,
                created_by_release TEXT NOT NULL,
                previous_event_hash TEXT,
                event_hash TEXT NOT NULL UNIQUE,
                schema_version TEXT NOT NULL,
                FOREIGN KEY (installation_id) REFERENCES installation_identity(installation_id),
                UNIQUE (installation_id, generation)
            )
            """
        )

    def _schema_ready(self, conn: sqlite3.Connection) -> bool:
        rows = {
            str(row["name"])
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' "
                "AND name IN ('installation_identity', 'installation_profile_events')"
            ).fetchall()
        }
        if rows != {"installation_identity", "installation_profile_events"}:
            return False
        identity_columns = {
            str(row["name"])
            for row in conn.execute("PRAGMA table_info(installation_identity)").fetchall()
        }
        return {
            "state_root_identity_hash",
            "bootstrap_authority_record_id",
            "authority_generation",
        } <= identity_columns

    def _validate_backfill_retry_database(
        self,
        seeded_identity: dict[str, Any],
        *,
        command_id: str,
    ) -> None:
        with sqlite3.connect(":memory:", isolation_level=None) as reference:
            reference.row_factory = sqlite3.Row
            self._ensure_schema(reference)
            expected_schema = self._schema_inventory(reference)
        with self._readonly_connection() as conn:
            if self._schema_inventory(conn) != expected_schema:
                raise InstallationProfileStoreError(
                    "installation profile retry schema is invalid"
                )
            identity = self._identity_row(conn)
            events: list[sqlite3.Row] = []
            if identity is not None:
                expected_identity = {
                    key: seeded_identity[key]
                    for key in (
                        "installation_id",
                        "binding_nonce_hash",
                        "state_root_location_hash",
                        "state_root_identity_hash",
                        "bootstrap_authority_record_id",
                        "authority_generation",
                        "created_at_utc",
                        "created_by_release",
                        "schema_version",
                    )
                }
                if identity != expected_identity:
                    raise InstallationProfileStoreError(
                        "installation profile retry identity is invalid"
                    )
                events = self._event_rows(conn, identity["installation_id"])
                self._validate_event_chain(identity, events)
            else:
                row = conn.execute(
                    "SELECT COUNT(*) AS count FROM installation_profile_events"
                ).fetchone()
                if row is None or int(row["count"]) != 0:
                    raise InstallationProfileStoreError(
                        "installation profile retry events are invalid"
                    )
            if len(events) > 1:
                raise InstallationProfileStoreError(
                    "installation profile retry events are invalid"
                )
            if events and str(events[0]["command_id"] or "") != str(command_id or ""):
                raise InstallationProfileStoreError(
                    "installation profile retry command is invalid"
                )

    def _schema_inventory(self, conn: sqlite3.Connection) -> list[tuple[Any, ...]]:
        return [
            tuple(row)
            for row in conn.execute(
                "SELECT type, name, tbl_name, sql FROM sqlite_master "
                "ORDER BY type, name, tbl_name"
            ).fetchall()
        ]

    def _new_identity(
        self,
        *,
        expected_root_identity_hash: str,
        identity_seed: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        if not expected_root_identity_hash:
            raise InstallationProfileStoreError("state root identity is unavailable")
        seed = dict(identity_seed or {})
        if seed and frozenset(seed) != frozenset(
            {
                "installation_id",
                "binding_nonce_hash",
                "bootstrap_recovery_nonce_hash",
                "created_at_utc",
            }
        ):
            raise InstallationProfileStoreError("installation identity seed is invalid")
        identity = {
            "installation_id": str(seed.get("installation_id") or uuid.uuid4()),
            "binding_nonce_hash": str(
                seed.get("binding_nonce_hash") or _sha256_text(secrets.token_urlsafe(32))
            ),
            "state_root_location_hash": self._state_root_location_hash(),
            "state_root_identity_hash": expected_root_identity_hash,
            "authority_generation": BOOTSTRAP_AUTHORITY_GENERATION,
            "bootstrap_recovery_nonce_hash": str(
                seed.get("bootstrap_recovery_nonce_hash")
                or _sha256_text(secrets.token_urlsafe(32))
            ),
            "created_at_utc": str(seed.get("created_at_utc") or self._now()),
            "created_by_release": self.created_by_release,
            "schema_version": INSTALLATION_IDENTITY_SCHEMA_VERSION,
        }
        try:
            issue = (
                self.bootstrap_authority.issue_or_recover
                if seed
                else self.bootstrap_authority.issue
            )
            identity["bootstrap_authority_record_id"] = issue(
                    installation_id=identity["installation_id"],
                    state_root_identity_hash=expected_root_identity_hash,
                    generation=BOOTSTRAP_AUTHORITY_GENERATION,
                    created_at_utc=identity["created_at_utc"],
                    created_by_release=identity["created_by_release"],
                )
        except BootstrapAuthorityError as exc:
            raise InstallationProfileStoreError("bootstrap authority unavailable") from exc
        return identity

    def _identity_from_bootstrap_intent(self, intent: dict[str, Any]) -> dict[str, Any]:
        try:
            return {
                "installation_id": _bounded_schema_text(intent["installation_id"]),
                "binding_nonce_hash": _bounded_schema_text(intent["binding_nonce_hash"]),
                "state_root_location_hash": _bounded_schema_text(intent["state_root_location_hash"]),
                "state_root_identity_hash": _bounded_schema_text(intent["state_root_identity_hash"]),
                "bootstrap_authority_record_id": _bounded_schema_text(
                    intent["bootstrap_authority_record_id"]
                ),
                "authority_generation": _bounded_schema_int(intent["authority_generation"]),
                "bootstrap_recovery_nonce_hash": _bounded_schema_text(
                    intent["bootstrap_recovery_nonce_hash"]
                ),
                "created_at_utc": _bounded_schema_text(intent["created_at_utc"]),
                "created_by_release": _bounded_schema_text(intent["created_by_release"]),
                "schema_version": INSTALLATION_IDENTITY_SCHEMA_VERSION,
            }
        except (KeyError, TypeError) as exc:
            raise InstallationProfileStoreError(
                "bootstrap recovery marker schema is invalid"
            ) from exc

    def _insert_identity(self, conn: sqlite3.Connection, identity: dict[str, Any]) -> None:
        conn.execute(
            """
            INSERT INTO installation_identity (
                singleton_id, installation_id, binding_nonce_hash,
                state_root_location_hash, state_root_identity_hash,
                bootstrap_authority_record_id, authority_generation,
                created_at_utc, created_by_release, schema_version
            ) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                identity["installation_id"],
                identity["binding_nonce_hash"],
                identity["state_root_location_hash"],
                identity["state_root_identity_hash"],
                identity["bootstrap_authority_record_id"],
                identity["authority_generation"],
                identity["created_at_utc"],
                identity["created_by_release"],
                identity["schema_version"],
            ),
        )

    def _marker_payload(self, identity: dict[str, Any]) -> dict[str, str]:
        payload = {
            "schema_version": INSTALLATION_BINDING_SCHEMA_VERSION,
            "installation_id": str(identity["installation_id"]),
            "binding_nonce_hash": str(identity["binding_nonce_hash"]),
            "state_root_location_hash": str(identity["state_root_location_hash"]),
            "state_root_identity_hash": str(identity["state_root_identity_hash"]),
            "bootstrap_authority_record_id": str(identity["bootstrap_authority_record_id"]),
            "authority_generation": _bounded_schema_int(identity["authority_generation"]),
            "created_by_release": str(identity.get("created_by_release") or self.created_by_release),
        }
        try:
            payload["authority_proof"] = self.bootstrap_authority.sign(payload)
        except BootstrapAuthorityError as exc:
            raise InstallationProfileStoreError("bootstrap authority unavailable") from exc
        return payload

    def _bootstrap_intent_payload(self, identity: dict[str, Any]) -> dict[str, str]:
        payload = {
            "schema_version": INSTALLATION_BOOTSTRAP_INTENT_SCHEMA_VERSION,
            "installation_id": str(identity["installation_id"]),
            "binding_nonce_hash": str(identity["binding_nonce_hash"]),
            "state_root_location_hash": str(identity["state_root_location_hash"]),
            "state_root_identity_hash": str(identity["state_root_identity_hash"]),
            "bootstrap_authority_record_id": str(identity["bootstrap_authority_record_id"]),
            "authority_generation": _bounded_schema_int(identity["authority_generation"]),
            "bootstrap_recovery_nonce_hash": str(identity["bootstrap_recovery_nonce_hash"]),
            "created_at_utc": str(identity["created_at_utc"]),
            "created_by_release": str(identity.get("created_by_release") or self.created_by_release),
            "database_location_hash": self._database_location_hash(),
        }
        payload["intent_hash"] = self._bootstrap_intent_hash(payload)
        try:
            payload["authority_proof"] = self.bootstrap_authority.sign(payload)
        except BootstrapAuthorityError as exc:
            raise InstallationProfileStoreError("bootstrap authority unavailable") from exc
        return payload

    def _stage_bootstrap_intent(self, identity: dict[str, Any]) -> None:
        marker = self._bootstrap_intent_payload(identity)
        self._write_marker_atomically(self.bootstrap_intent_marker_path, marker)

    def _valid_bootstrap_intent_or_none(
        self,
        *,
        expected_root_identity_hash: str,
    ) -> dict[str, Any] | None:
        if not self.bootstrap_intent_marker_path.exists():
            return None
        return self._read_bootstrap_intent(
            expected_root_identity_hash=expected_root_identity_hash
        )

    def _read_bootstrap_intent(
        self,
        *,
        expected_root_identity_hash: str,
    ) -> dict[str, Any]:
        marker = self._read_marker(self.bootstrap_intent_marker_path)
        if marker.get("schema_version") != INSTALLATION_BOOTSTRAP_INTENT_SCHEMA_VERSION:
            raise InstallationProfileStoreError("bootstrap recovery marker schema mismatch")
        required = (
            "installation_id",
            "binding_nonce_hash",
            "state_root_location_hash",
            "state_root_identity_hash",
            "bootstrap_authority_record_id",
            "authority_generation",
            "bootstrap_recovery_nonce_hash",
            "created_at_utc",
            "created_by_release",
            "database_location_hash",
            "intent_hash",
            "authority_proof",
        )
        for key in required:
            if key == "authority_generation":
                if not isinstance(marker.get(key), int):
                    raise InstallationProfileStoreError(
                        "bootstrap recovery marker missing authority_generation"
                    )
                continue
            if not isinstance(marker.get(key), str) or not str(marker.get(key)).strip():
                raise InstallationProfileStoreError(f"bootstrap recovery marker missing {key}")
        if marker["created_by_release"] != self.created_by_release:
            raise InstallationProfileStoreError("bootstrap recovery marker release mismatch")
        if marker["database_location_hash"] != self._database_location_hash():
            raise InstallationProfileStoreError("bootstrap recovery marker database mismatch")
        if marker["state_root_location_hash"] != self._state_root_location_hash():
            raise InstallationProfileStoreError("bootstrap recovery marker location mismatch")
        if marker["state_root_identity_hash"] != expected_root_identity_hash:
            raise InstallationProfileStoreError("bootstrap recovery marker root identity mismatch")
        if _bounded_schema_int(marker["authority_generation"]) != BOOTSTRAP_AUTHORITY_GENERATION:
            raise InstallationProfileStoreError("bootstrap recovery marker authority generation mismatch")
        if not str(marker["binding_nonce_hash"]).startswith("sha256:"):
            raise InstallationProfileStoreError("bootstrap recovery marker nonce mismatch")
        if not str(marker["bootstrap_recovery_nonce_hash"]).startswith("sha256:"):
            raise InstallationProfileStoreError("bootstrap recovery marker recovery nonce mismatch")
        if marker["intent_hash"] != self._bootstrap_intent_hash(marker):
            raise InstallationProfileStoreError("bootstrap recovery marker hash mismatch")
        try:
            self.bootstrap_authority.validate(
                marker,
                proof_key="authority_proof",
                expected_root_identity_hash=expected_root_identity_hash,
            )
        except BootstrapAuthorityError as exc:
            raise InstallationProfileStoreError("bootstrap recovery authority is invalid") from exc
        return marker

    def _bootstrap_intent_hash(self, marker: dict[str, Any]) -> str:
        payload = {
            key: value
            for key, value in marker.items()
            if key not in {"intent_hash", "authority_proof"}
        }
        return _sha256_payload(payload)

    def _validate_bootstrap_intent_matches_identity(
        self,
        intent: dict[str, Any] | None,
        identity: dict[str, Any],
        *,
        expected_root_identity_hash: str,
    ) -> None:
        if intent is None:
            raise InstallationProfileStoreError("bootstrap recovery marker is missing")
        if intent.get("installation_id") != identity["installation_id"]:
            raise InstallationProfileStoreError("bootstrap recovery marker identity mismatch")
        if intent.get("binding_nonce_hash") != identity["binding_nonce_hash"]:
            raise InstallationProfileStoreError("bootstrap recovery marker nonce mismatch")
        if intent.get("state_root_location_hash") != identity["state_root_location_hash"]:
            raise InstallationProfileStoreError("bootstrap recovery marker location mismatch")
        if intent.get("state_root_identity_hash") != identity["state_root_identity_hash"]:
            raise InstallationProfileStoreError("bootstrap recovery marker root identity mismatch")
        if identity["state_root_identity_hash"] != expected_root_identity_hash:
            raise InstallationProfileStoreError("installation identity root mismatch")
        if intent.get("bootstrap_authority_record_id") != identity["bootstrap_authority_record_id"]:
            raise InstallationProfileStoreError("bootstrap recovery marker authority mismatch")
        if _bounded_schema_int(intent.get("authority_generation")) != _bounded_schema_int(
            identity.get("authority_generation")
        ):
            raise InstallationProfileStoreError("bootstrap recovery marker authority generation mismatch")

    def _clear_bootstrap_intent_marker(self) -> None:
        for path in (
            self.bootstrap_intent_marker_path,
            self.bootstrap_intent_marker_path.with_name(self.bootstrap_intent_marker_path.name + ".tmp"),
        ):
            try:
                path.unlink()
            except FileNotFoundError:
                pass

    def _database_location_hash(self) -> str:
        canonical = os.path.abspath(os.fspath(self._logical_db_path))
        return _sha256_text(canonical.replace("\\", "/"))

    def _state_root_location_hash(self) -> str:
        if self._trusted_root_identity_hash:
            canonical = os.path.normcase(os.path.abspath(os.fspath(self.state_root)))
        else:
            canonical = os.path.normcase(str(self.state_root.resolve(strict=True)))
        return _sha256_text(canonical.replace("\\", "/"))

    def _expected_root_identity_hash(self, supplied: str) -> str:
        expected = str(supplied or "").strip()
        if expected:
            return expected
        from yuvin.state_root_classifier import classify_state_root

        observation = classify_state_root(self.state_root)
        if (
            not observation.root_existed
            or observation.is_symlink_or_reparse_point
            or observation.failure_reason
        ):
            return ""
        return observation.root_identity_hash

    def _has_bootstrap_artifacts(self) -> bool:
        bootstrap_artifacts = internal_control_entry_names() - {INSTALLATION_CLAIM_LOCK}
        return any((self._io_state_root / entry_name).exists() for entry_name in bootstrap_artifacts)

    def _write_marker_atomically(self, path: Path, payload: dict[str, Any]) -> None:
        tmp = path.with_name(path.name + ".tmp")
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n"
        with tmp.open("w", encoding="utf-8") as handle:
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
        tmp.replace(path)

    def _write_marker_create_new(self, path: Path, payload: dict[str, Any]) -> None:
        """Publish a trusted-root marker through its newly created exact descriptor.

        The final component is never replaced or removed.  A partial write fails
        closed and deliberately blocks automatic retry instead of allowing a
        pathname cleanup race to overwrite foreign state.
        """
        encoded = (
            json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n"
        ).encode("utf-8")
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
        flags |= int(getattr(os, "O_BINARY", 0))
        flags |= int(getattr(os, "O_NOFOLLOW", 0))
        fd: int | None = None
        try:
            fd = os.open(os.fspath(path), flags, 0o600)
            view = memoryview(encoded)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError("short marker write")
                view = view[written:]
            os.fsync(fd)
            opened = os.fstat(fd)
            if not stat.S_ISREG(opened.st_mode):
                raise InstallationProfileStoreError(
                    "installation binding marker type is invalid"
                )
        except FileExistsError as exc:
            raise InstallationProfileStoreError(
                "installation binding marker already exists"
            ) from exc
        except InstallationProfileStoreError:
            raise
        except Exception as exc:
            raise InstallationProfileStoreError(
                "installation binding marker could not be published"
            ) from exc
        finally:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass

    def _stage_binding_marker(self, identity: dict[str, Any]) -> None:
        marker = self._marker_payload(identity)
        if self._trusted_io_enabled:
            self._write_marker_create_new(self.staged_binding_marker_path, marker)
        else:
            self._write_marker_atomically(self.staged_binding_marker_path, marker)

    def _publish_binding_marker(self, identity: dict[str, Any]) -> None:
        marker = self._marker_payload(identity)
        expected_root_identity_hash = self._expected_root_identity_hash(
            self._trusted_root_identity_hash
        )
        if self.binding_marker_path.exists():
            final = self._read_marker(self.binding_marker_path)
            if final != marker:
                raise InstallationProfileStoreError(
                    "installation binding marker payload mismatch"
                )
            self._validate_binding_marker(
                final,
                identity,
                marker_kind="installation",
                expected_root_identity_hash=expected_root_identity_hash,
            )
            return
        if not self.staged_binding_marker_path.exists():
            self._stage_binding_marker(identity)
        staged = self._read_marker(self.staged_binding_marker_path)
        if staged != marker:
            raise InstallationProfileStoreError(
                "staged installation marker payload mismatch"
            )
        self._validate_binding_marker(
            staged,
            identity,
            marker_kind="staged",
            expected_root_identity_hash=expected_root_identity_hash,
        )
        if self._trusted_io_enabled:
            self._write_marker_create_new(self.binding_marker_path, marker)
        else:
            self.staged_binding_marker_path.replace(self.binding_marker_path)

    def _append_event(
        self,
        conn: sqlite3.Connection,
        *,
        identity: dict[str, Any],
        profile_id: str,
        reason_code: str,
        actor_kind: str,
        actor_id: str,
        command_id: str,
        expected_generation: int,
        previous_profile_id: str | None,
        previous_event_hash: str | None,
    ) -> InstallationProfileRecord:
        if reason_code not in ALLOWED_REASON_CODES:
            raise InstallationProfileStoreError(f"unsupported profile reason: {reason_code}")
        event_id = str(uuid.uuid4())
        generation = int(expected_generation) + 1
        created_at = self._now()
        actor_id_hash = hash_public_identifier(actor_id)
        event_payload = {
            "schema_version": INSTALLATION_PROFILE_SCHEMA_VERSION,
            "event_id": event_id,
            "installation_id": identity["installation_id"],
            "generation": generation,
            "previous_profile_id": previous_profile_id,
            "profile_id": profile_id,
            "reason_code": reason_code,
            "actor_kind": str(actor_kind or "operator"),
            "actor_id_hash": actor_id_hash,
            "command_id_hash": hash_public_identifier(command_id),
            "expected_generation": int(expected_generation),
            "created_at_utc": created_at,
            "created_by_release": self.created_by_release,
            "previous_event_hash": previous_event_hash,
        }
        event_hash = _sha256_payload(event_payload)
        conn.execute(
            """
            INSERT INTO installation_profile_events (
                event_id, installation_id, generation, previous_profile_id, profile_id,
                reason_code, actor_kind, actor_id_hash, command_id, expected_generation,
                created_at_utc, created_by_release, previous_event_hash, event_hash, schema_version
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event_id,
                identity["installation_id"],
                generation,
                previous_profile_id,
                profile_id,
                reason_code,
                str(actor_kind or "operator"),
                actor_id_hash,
                str(command_id or "") or None,
                int(expected_generation),
                created_at,
                self.created_by_release,
                previous_event_hash,
                event_hash,
                INSTALLATION_PROFILE_SCHEMA_VERSION,
            ),
        )
        return InstallationProfileRecord(
            installation_id=identity["installation_id"],
            profile_id=profile_id,
            generation=generation,
            selection_reason=reason_code,
            created_at_utc=created_at,
            created_by_release=self.created_by_release,
            previous_event_hash=previous_event_hash,
            record_hash=event_hash,
        )

    def _read_identity_and_events(
        self,
        *,
        expected_root_identity_hash: str,
    ) -> tuple[dict[str, Any], list[sqlite3.Row]]:
        if not self.db_path.exists():
            raise InstallationProfileStoreError("installation profile database is missing")
        with self._readonly_connection() as conn:
            if not self._schema_ready(conn):
                raise InstallationProfileStoreError("installation profile schema is missing")
            identity = self._identity_row(conn)
            if identity is None:
                raise InstallationProfileStoreError("installation identity is missing")
            self._validate_binding(
                identity,
                expected_root_identity_hash=expected_root_identity_hash,
            )
            events = self._event_rows(conn, identity["installation_id"])
            self._validate_event_chain(identity, events)
            return identity, events

    def _identity_row(self, conn: sqlite3.Connection) -> dict[str, Any] | None:
        row = conn.execute(
            "SELECT installation_id, binding_nonce_hash, state_root_location_hash, "
            "state_root_identity_hash, bootstrap_authority_record_id, authority_generation, "
            "created_at_utc, created_by_release, schema_version "
            "FROM installation_identity WHERE singleton_id = 1"
        ).fetchone()
        return dict(row) if row is not None else None

    def _event_rows(self, conn: sqlite3.Connection, installation_id: str) -> list[sqlite3.Row]:
        return list(
            conn.execute(
                """
                SELECT event_id, installation_id, generation, previous_profile_id, profile_id,
                       reason_code, actor_kind, actor_id_hash, command_id, expected_generation,
                       created_at_utc, created_by_release, previous_event_hash, event_hash, schema_version
                FROM installation_profile_events
                WHERE installation_id = ?
                ORDER BY generation ASC
                """,
                (installation_id,),
            )
        )

    def _event_by_command_id(self, conn: sqlite3.Connection, command_id: str) -> sqlite3.Row | None:
        return conn.execute(
            """
            SELECT event_id, installation_id, generation, previous_profile_id, profile_id,
                   reason_code, actor_kind, actor_id_hash, command_id, expected_generation,
                   created_at_utc, created_by_release, previous_event_hash, event_hash, schema_version
            FROM installation_profile_events
            WHERE command_id = ?
            """,
            (command_id,),
        ).fetchone()

    def _validate_binding(
        self,
        identity: dict[str, Any],
        *,
        expected_root_identity_hash: str = "",
    ) -> None:
        if not self.binding_marker_path.exists():
            raise InstallationProfileStoreError("installation binding marker is missing")
        marker = self._read_marker(self.binding_marker_path)
        self._validate_binding_marker(
            marker,
            identity,
            marker_kind="installation",
            expected_root_identity_hash=self._expected_root_identity_hash(
                expected_root_identity_hash
            ),
        )

    def _validate_binding_marker(
        self,
        marker: dict[str, Any],
        identity: dict[str, Any],
        *,
        marker_kind: str,
        expected_root_identity_hash: str,
    ) -> None:
        if marker.get("schema_version") != INSTALLATION_BINDING_SCHEMA_VERSION:
            raise InstallationProfileStoreError(f"{marker_kind} binding marker schema mismatch")
        if marker.get("installation_id") != identity["installation_id"]:
            raise InstallationProfileStoreError(f"{marker_kind} binding marker identity mismatch")
        if marker.get("binding_nonce_hash") != identity["binding_nonce_hash"]:
            raise InstallationProfileStoreError(f"{marker_kind} binding marker nonce mismatch")
        location_hash = self._state_root_location_hash()
        if identity.get("state_root_location_hash") != location_hash:
            raise InstallationProfileStoreError("installation identity location mismatch")
        if marker.get("state_root_location_hash") != location_hash:
            raise InstallationProfileStoreError(f"{marker_kind} binding marker location mismatch")
        if not expected_root_identity_hash:
            raise InstallationProfileStoreError("state root identity is unavailable")
        if identity.get("state_root_identity_hash") != expected_root_identity_hash:
            raise InstallationProfileStoreError("installation identity root mismatch")
        if marker.get("state_root_identity_hash") != expected_root_identity_hash:
            raise InstallationProfileStoreError(f"{marker_kind} binding marker root mismatch")
        if marker.get("bootstrap_authority_record_id") != identity.get("bootstrap_authority_record_id"):
            raise InstallationProfileStoreError(f"{marker_kind} binding marker authority mismatch")
        if _bounded_schema_int(marker.get("authority_generation")) != _bounded_schema_int(
            identity.get("authority_generation")
        ):
            raise InstallationProfileStoreError(f"{marker_kind} binding marker authority generation mismatch")
        try:
            self.bootstrap_authority.validate(
                marker,
                proof_key="authority_proof",
                expected_root_identity_hash=expected_root_identity_hash,
            )
        except BootstrapAuthorityError as exc:
            raise InstallationProfileStoreError(
                f"{marker_kind} bootstrap authority is invalid"
            ) from exc

    def _recover_or_validate_binding(
        self,
        identity: dict[str, Any],
        *,
        expected_root_identity_hash: str,
    ) -> None:
        if self.binding_marker_path.exists():
            self._validate_binding(
                identity,
                expected_root_identity_hash=expected_root_identity_hash,
            )
            return
        self._validate_bootstrap_intent_matches_identity(
            self._read_bootstrap_intent(
                expected_root_identity_hash=expected_root_identity_hash
            ),
            identity,
            expected_root_identity_hash=expected_root_identity_hash,
        )
        if not self.staged_binding_marker_path.exists():
            raise InstallationProfileStoreError("installation binding marker is missing")
        staged = self._read_marker(self.staged_binding_marker_path)
        self._validate_binding_marker(
            staged,
            identity,
            marker_kind="staged",
            expected_root_identity_hash=expected_root_identity_hash,
        )
        self._publish_binding_marker(identity)

    def _read_marker(self, path: Path) -> dict[str, Any]:
        try:
            marker = json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise InstallationProfileStoreError(f"installation binding marker is unreadable: {type(exc).__name__}") from exc
        if not isinstance(marker, dict):
            raise InstallationProfileStoreError("installation binding marker is not an object")
        return marker

    def _validate_event_chain(self, identity: dict[str, Any], events: list[sqlite3.Row]) -> None:
        previous_hash = None
        expected_generation = 1
        for event in events:
            if _bounded_schema_int(event["generation"]) != expected_generation:
                raise InstallationProfileStoreError("installation profile generation gap")
            if event["previous_event_hash"] != previous_hash:
                raise InstallationProfileStoreError("installation profile hash chain mismatch")
            recomputed = self._event_hash_from_row(event)
            if recomputed != event["event_hash"]:
                raise InstallationProfileStoreError("installation profile event hash mismatch")
            if event["installation_id"] != identity["installation_id"]:
                raise InstallationProfileStoreError("installation profile identity mismatch")
            previous_hash = str(event["event_hash"])
            expected_generation += 1

    def _event_hash_from_row(self, event: sqlite3.Row) -> str:
        payload = {
            "schema_version": event["schema_version"],
            "event_id": event["event_id"],
            "installation_id": event["installation_id"],
            "generation": _bounded_schema_int(event["generation"]),
            "previous_profile_id": event["previous_profile_id"],
            "profile_id": event["profile_id"],
            "reason_code": event["reason_code"],
            "actor_kind": event["actor_kind"],
            "actor_id_hash": event["actor_id_hash"] or "",
            "command_id_hash": hash_public_identifier(event["command_id"] or ""),
            "expected_generation": _bounded_schema_int(event["expected_generation"]),
            "created_at_utc": event["created_at_utc"],
            "created_by_release": event["created_by_release"],
            "previous_event_hash": event["previous_event_hash"],
        }
        return _sha256_payload(payload)

    def _record_from_event(self, identity: dict[str, Any], event: sqlite3.Row) -> InstallationProfileRecord:
        return InstallationProfileRecord(
            installation_id=identity["installation_id"],
            profile_id=str(event["profile_id"]),
            generation=_bounded_schema_int(event["generation"]),
            selection_reason=str(event["reason_code"]),
            created_at_utc=str(event["created_at_utc"]),
            created_by_release=str(event["created_by_release"]),
            previous_event_hash=event["previous_event_hash"],
            record_hash=str(event["event_hash"]),
        )

    def _assert_no_non_control_entries(self) -> None:
        control = internal_control_entry_names()
        for entry in self._io_state_root.iterdir():
            if entry.name not in control:
                raise InstallationProfileStoreError("state root is no longer empty under installation claim")

    def _now(self) -> str:
        if self._clock is not None:
            value = self._clock()
            if isinstance(value, datetime):
                return value.astimezone(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")
            return str(value)
        return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _sha256_text(text: str) -> str:
    return "sha256:" + hashlib.sha256(str(text).encode("utf-8")).hexdigest()


def _sha256_payload(payload: Any) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


def _bounded_schema_int(value: Any) -> int:
    if type(value) is not int:
        raise InstallationProfileStoreError("installation profile integer field is invalid")
    return value


def _bounded_schema_text(value: Any) -> str:
    if not isinstance(value, str) or not value:
        raise InstallationProfileStoreError("installation profile text field is invalid")
    return value


__all__ = [
    "ALLOWED_REASON_CODES",
    "INSTALLATION_BINDING_SCHEMA_VERSION",
    "INSTALLATION_BOOTSTRAP_INTENT_SCHEMA_VERSION",
    "INSTALLATION_IDENTITY_SCHEMA_VERSION",
    "INSTALLATION_STORE_SCHEMA_VERSION",
    "InstallationProfileStatus",
    "InstallationProfileStore",
    "InstallationProfileStoreError",
]
