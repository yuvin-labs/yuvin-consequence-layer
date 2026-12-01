"""SQLite-only durable issuance ledger for Consequence Passport v2.

This is deliberately *not* an issuance API, signer, worker, or action
transition service.  It persists the exact, already assembled canonical bytes
that a later trusted issuer is allowed to sign.  The ledger never accepts an
arbitrary signer payload: the caller must supply the frozen v2 payload hash and
canonical JSON bound to one committed ``VERIFIED`` action identity.

The ledger shares the configured canonical SQLite database path.  It reads the
immutable assurance-profile binding written at proposal creation and fails
closed when that binding, the payload subject, or the snapshot identity do not
agree.  A later CP6 signer service can use the claimed intent, self-verify its
signature, and persist the exact envelope through the narrow verifier callback
below.
"""
from __future__ import annotations

import json
import re
import sqlite3
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping

from yuvin.kernel.consequence_passport_contracts_v2 import (
    ConsequencePassportEnvelopeV2,
    ConsequencePassportPayloadV2,
    canonical_consequence_passport_json_v2,
    decode_consequence_passport_json_v2,
    sha256_consequence_passport_value_v2,
)


CONSEQUENCE_PASSPORT_ISSUANCE_LEDGER_SCHEMA_VERSION = (
    "yuvin.consequence_passport_issuance_ledger.v1"
)
_IDENTIFIER_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._:-]{0,255}$")
_HASH_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_REASON_CODE_RE = re.compile(r"^[a-z][a-z0-9._:-]{0,255}$")
_QUEUED = "QUEUED"
_CLAIMED = "CLAIMED"
_RETRY_SCHEDULED = "RETRY_SCHEDULED"
_ENVELOPE_RECORDED = "ENVELOPE_RECORDED"
_INTERVENTION_REQUIRED = "INTERVENTION_REQUIRED"


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_iso(value: str) -> datetime:
    text = str(value or "").strip()
    if not text:
        raise ValueError("consequence_passport_issuance.timestamp_required")
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValueError("consequence_passport_issuance.timestamp_invalid") from exc
    if parsed.tzinfo is None:
        raise ValueError("consequence_passport_issuance.timestamp_timezone_required")
    return parsed.astimezone(timezone.utc)


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _identifier(value: Any, name: str) -> str:
    text = str(value or "").strip()
    if not _IDENTIFIER_RE.fullmatch(text):
        raise ValueError(f"consequence_passport_issuance.{name}_invalid")
    return text


def _hash(value: Any, name: str) -> str:
    text = str(value or "").strip()
    if not _HASH_RE.fullmatch(text):
        raise ValueError(f"consequence_passport_issuance.{name}_invalid")
    return text


def _reason_code(value: Any) -> str:
    text = str(value or "").strip()
    if not _REASON_CODE_RE.fullmatch(text):
        raise ValueError("consequence_passport_issuance.reason_code_invalid")
    return text


def _positive_int(value: Any, name: str) -> int:
    if isinstance(value, bool):
        raise ValueError(f"consequence_passport_issuance.{name}_invalid")
    try:
        normalized = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"consequence_passport_issuance.{name}_invalid") from exc
    if normalized < 1:
        raise ValueError(f"consequence_passport_issuance.{name}_invalid")
    return normalized


def _identity_material(
    *,
    tenant_id: str,
    action_id: str,
    expected_verified_state_version: int,
    assurance_profile_binding_hash: str,
    canonical_snapshot_hash: str,
) -> dict[str, Any]:
    return {
        "schema_version": CONSEQUENCE_PASSPORT_ISSUANCE_LEDGER_SCHEMA_VERSION,
        "tenant_id": tenant_id,
        "action_id": action_id,
        "expected_state": "VERIFIED",
        "expected_verified_state_version": expected_verified_state_version,
        "assurance_profile_binding_hash": assurance_profile_binding_hash,
        "canonical_snapshot_hash": canonical_snapshot_hash,
    }


@dataclass(frozen=True)
class ConsequencePassportIssuanceIntentV1:
    """Immutable identity and frozen bytes for one passport issuance attempt."""

    tenant_id: str
    action_id: str
    expected_verified_state_version: int
    assurance_profile_binding_hash: str
    assurance_profile_hash: str
    canonical_snapshot_hash: str
    canonical_payload_hash: str
    canonical_payload_json: str
    identity_fingerprint: str = ""
    idempotency_fingerprint: str = ""
    intent_id: str = ""
    status: str = _QUEUED
    worker_id: str = ""
    lease_id: str = ""
    lease_epoch: int = 0
    lease_expires_at: str = ""
    attempt_count: int = 0
    next_attempt_at: str = ""
    completed_at: str = ""
    intervention_reason_code: str = ""
    created_at: str = ""
    updated_at: str = ""
    schema_version: str = CONSEQUENCE_PASSPORT_ISSUANCE_LEDGER_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.schema_version != CONSEQUENCE_PASSPORT_ISSUANCE_LEDGER_SCHEMA_VERSION:
            raise ValueError("consequence_passport_issuance.schema_version_mismatch")
        for name in ("tenant_id", "action_id"):
            object.__setattr__(self, name, _identifier(getattr(self, name), name))
        for name in (
            "assurance_profile_binding_hash",
            "assurance_profile_hash",
            "canonical_snapshot_hash",
            "canonical_payload_hash",
        ):
            object.__setattr__(self, name, _hash(getattr(self, name), name))
        object.__setattr__(
            self,
            "expected_verified_state_version",
            _positive_int(self.expected_verified_state_version, "expected_verified_state_version"),
        )
        frozen = str(self.canonical_payload_json or "")
        payload = decode_consequence_passport_json_v2(frozen)
        if canonical_consequence_passport_json_v2(payload) != frozen:
            raise ValueError("consequence_passport_issuance.canonical_payload_json_required")
        ConsequencePassportPayloadV2.from_mapping(payload)
        if str(payload.get("payload_hash") or "") != self.canonical_payload_hash:
            raise ValueError("consequence_passport_issuance.canonical_payload_hash_mismatch")
        subject = payload.get("subject")
        issuance = payload.get("issuance")
        profile = payload.get("assurance_profile")
        if not isinstance(subject, Mapping) or subject.get("action_id") != self.action_id:
            raise ValueError("consequence_passport_issuance.payload_action_mismatch")
        if subject.get("state") != "VERIFIED":
            raise ValueError("consequence_passport_issuance.payload_verified_state_required")
        if subject.get("state_version") != self.expected_verified_state_version:
            raise ValueError("consequence_passport_issuance.payload_state_version_mismatch")
        if not isinstance(issuance, Mapping) or issuance.get("canonical_snapshot_hash") != self.canonical_snapshot_hash:
            raise ValueError("consequence_passport_issuance.payload_snapshot_mismatch")
        if not isinstance(profile, Mapping) or profile.get("profile_hash") != self.assurance_profile_hash:
            raise ValueError("consequence_passport_issuance.payload_profile_mismatch")
        object.__setattr__(self, "canonical_payload_json", frozen)
        identity = sha256_consequence_passport_value_v2(
            _identity_material(
                tenant_id=self.tenant_id,
                action_id=self.action_id,
                expected_verified_state_version=self.expected_verified_state_version,
                assurance_profile_binding_hash=self.assurance_profile_binding_hash,
                canonical_snapshot_hash=self.canonical_snapshot_hash,
            )
        )
        if self.identity_fingerprint and self.identity_fingerprint != identity:
            raise ValueError("consequence_passport_issuance.identity_fingerprint_mismatch")
        object.__setattr__(self, "identity_fingerprint", identity)
        idempotency = sha256_consequence_passport_value_v2(
            {"identity_fingerprint": identity, "canonical_payload_hash": self.canonical_payload_hash}
        )
        if self.idempotency_fingerprint and self.idempotency_fingerprint != idempotency:
            raise ValueError("consequence_passport_issuance.idempotency_fingerprint_mismatch")
        object.__setattr__(self, "idempotency_fingerprint", idempotency)
        intent_id = "cpi1_" + identity[7:39]
        if self.intent_id and self.intent_id != intent_id:
            raise ValueError("consequence_passport_issuance.intent_id_mismatch")
        object.__setattr__(self, "intent_id", intent_id)
        if self.status not in {
            _QUEUED,
            _CLAIMED,
            _RETRY_SCHEDULED,
            _ENVELOPE_RECORDED,
            _INTERVENTION_REQUIRED,
        }:
            raise ValueError("consequence_passport_issuance.status_invalid")
        object.__setattr__(self, "attempt_count", max(0, int(self.attempt_count)))
        object.__setattr__(self, "lease_epoch", max(0, int(self.lease_epoch)))
        for name in ("worker_id", "lease_id", "lease_expires_at", "next_attempt_at", "completed_at", "intervention_reason_code", "created_at", "updated_at"):
            object.__setattr__(self, name, str(getattr(self, name) or "").strip())
        if self.worker_id:
            _identifier(self.worker_id, "worker_id")
        if self.lease_id:
            _identifier(self.lease_id, "lease_id")
        for name in ("lease_expires_at", "next_attempt_at", "completed_at", "created_at", "updated_at"):
            value = getattr(self, name)
            if value:
                _parse_iso(value)
        if self.intervention_reason_code:
            _reason_code(self.intervention_reason_code)

    def to_dict(self) -> dict[str, Any]:
        """Return the immutable, secret-free ledger projection."""

        return {
            "schema_version": self.schema_version,
            "intent_id": self.intent_id,
            "tenant_id": self.tenant_id,
            "action_id": self.action_id,
            "expected_state": "VERIFIED",
            "expected_verified_state_version": self.expected_verified_state_version,
            "assurance_profile_binding_hash": self.assurance_profile_binding_hash,
            "assurance_profile_hash": self.assurance_profile_hash,
            "canonical_snapshot_hash": self.canonical_snapshot_hash,
            "canonical_payload_hash": self.canonical_payload_hash,
            "identity_fingerprint": self.identity_fingerprint,
            "idempotency_fingerprint": self.idempotency_fingerprint,
            "status": self.status,
            "worker_id": self.worker_id,
            "lease_id": self.lease_id,
            "lease_epoch": self.lease_epoch,
            "lease_expires_at": self.lease_expires_at,
            "attempt_count": self.attempt_count,
            "next_attempt_at": self.next_attempt_at,
            "completed_at": self.completed_at,
            "intervention_reason_code": self.intervention_reason_code,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


@dataclass(frozen=True)
class ConsequencePassportEnvelopeRecordV1:
    tenant_id: str
    action_id: str
    intent_id: str
    envelope_id: str
    canonical_payload_hash: str
    envelope_hash: str
    canonical_envelope_json: str
    signer_key_id: str
    trust_bundle_id: str
    trust_bundle_version: str
    self_verified_at: str
    schema_version: str = CONSEQUENCE_PASSPORT_ISSUANCE_LEDGER_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.schema_version != CONSEQUENCE_PASSPORT_ISSUANCE_LEDGER_SCHEMA_VERSION:
            raise ValueError("consequence_passport_issuance.schema_version_mismatch")
        for name in ("tenant_id", "action_id", "intent_id", "envelope_id", "signer_key_id", "trust_bundle_id", "trust_bundle_version"):
            object.__setattr__(self, name, _identifier(getattr(self, name), name))
        for name in ("canonical_payload_hash", "envelope_hash"):
            object.__setattr__(self, name, _hash(getattr(self, name), name))
        envelope = decode_consequence_passport_json_v2(str(self.canonical_envelope_json or ""))
        if canonical_consequence_passport_json_v2(envelope) != self.canonical_envelope_json:
            raise ValueError("consequence_passport_issuance.canonical_envelope_json_required")
        ConsequencePassportEnvelopeV2.from_mapping(envelope)
        if sha256_consequence_passport_value_v2(envelope) != self.envelope_hash:
            raise ValueError("consequence_passport_issuance.envelope_hash_mismatch")
        payload = envelope.get("payload")
        if (
            not isinstance(payload, Mapping)
            or payload.get("payload_hash") != self.canonical_payload_hash
        ):
            raise ValueError("consequence_passport_issuance.envelope_payload_hash_mismatch")
        signature = envelope.get("signature")
        trust = envelope.get("trust_bundle")
        if not isinstance(signature, Mapping) or signature.get("key_id") != self.signer_key_id:
            raise ValueError("consequence_passport_issuance.signer_binding_mismatch")
        if not isinstance(trust, Mapping) or trust.get("bundle_id") != self.trust_bundle_id or trust.get("version") != self.trust_bundle_version:
            raise ValueError("consequence_passport_issuance.trust_bundle_binding_mismatch")
        _parse_iso(self.self_verified_at)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "tenant_id": self.tenant_id,
            "action_id": self.action_id,
            "intent_id": self.intent_id,
            "envelope_id": self.envelope_id,
            "canonical_payload_hash": self.canonical_payload_hash,
            "envelope_hash": self.envelope_hash,
            "signer_key_id": self.signer_key_id,
            "trust_bundle_id": self.trust_bundle_id,
            "trust_bundle_version": self.trust_bundle_version,
            "self_verified_at": self.self_verified_at,
        }


@dataclass(frozen=True)
class ConsequencePassportIssuanceFailureV1:
    failure_id: str
    tenant_id: str
    intent_id: str
    attempt_count: int
    category: str
    reason_code: str
    occurred_at: str
    failure_hash: str
    schema_version: str = CONSEQUENCE_PASSPORT_ISSUANCE_LEDGER_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.schema_version != CONSEQUENCE_PASSPORT_ISSUANCE_LEDGER_SCHEMA_VERSION:
            raise ValueError("consequence_passport_issuance.schema_version_mismatch")
        for name in ("failure_id", "tenant_id", "intent_id"):
            object.__setattr__(self, name, _identifier(getattr(self, name), name))
        if self.category not in {"RETRY", "INTERVENTION"}:
            raise ValueError("consequence_passport_issuance.failure_category_invalid")
        object.__setattr__(self, "reason_code", _reason_code(self.reason_code))
        object.__setattr__(self, "attempt_count", max(0, int(self.attempt_count)))
        _parse_iso(self.occurred_at)
        expected = sha256_consequence_passport_value_v2(
            {
                "tenant_id": self.tenant_id,
                "intent_id": self.intent_id,
                "attempt_count": self.attempt_count,
                "category": self.category,
                "reason_code": self.reason_code,
                "occurred_at": self.occurred_at,
            }
        )
        if self.failure_hash != expected:
            raise ValueError("consequence_passport_issuance.failure_hash_mismatch")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "failure_id": self.failure_id,
            "tenant_id": self.tenant_id,
            "intent_id": self.intent_id,
            "attempt_count": self.attempt_count,
            "category": self.category,
            "reason_code": self.reason_code,
            "occurred_at": self.occurred_at,
            "failure_hash": self.failure_hash,
        }


class SQLiteConsequencePassportIssuanceLedger:
    """Durable claim/retry/envelope persistence for frozen Passport v2 bytes.

    ``envelope_verifier`` is intentionally verification-only and is supplied by
    a later trusted signer/verification composition root.  This module has no
    signing key, network client, or fallback verifier.  Omitting it fails
    closed when an envelope is submitted.
    """

    def __init__(
        self,
        path: str | Path,
        *,
        envelope_verifier: Callable[[Mapping[str, Any]], bool] | None = None,
    ) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._envelope_verifier = envelope_verifier
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.path, timeout=30.0)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 5000")
        try:
            connection.execute("PRAGMA journal_mode = WAL")
        except sqlite3.OperationalError as exc:
            if "locked" not in str(exc).lower():
                raise
        try:
            yield connection
        except Exception:
            connection.rollback()
            raise
        else:
            connection.commit()
        finally:
            connection.close()

    def _init_schema(self) -> None:
        with self._connect() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS consequence_passport_issuance_intents_v1 (
                    tenant_id TEXT NOT NULL,
                    intent_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    expected_verified_state_version INTEGER NOT NULL,
                    assurance_profile_binding_hash TEXT NOT NULL,
                    assurance_profile_hash TEXT NOT NULL,
                    canonical_snapshot_hash TEXT NOT NULL,
                    canonical_payload_hash TEXT NOT NULL,
                    canonical_payload_json TEXT NOT NULL,
                    identity_fingerprint TEXT NOT NULL,
                    idempotency_fingerprint TEXT NOT NULL,
                    status TEXT NOT NULL,
                    worker_id TEXT NOT NULL DEFAULT '',
                    lease_id TEXT NOT NULL DEFAULT '',
                    lease_epoch INTEGER NOT NULL DEFAULT 0,
                    lease_expires_at TEXT NOT NULL DEFAULT '',
                    attempt_count INTEGER NOT NULL DEFAULT 0,
                    next_attempt_at TEXT NOT NULL DEFAULT '',
                    completed_at TEXT NOT NULL DEFAULT '',
                    intervention_reason_code TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    schema_version TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, intent_id),
                    UNIQUE (tenant_id, identity_fingerprint)
                );
                CREATE TABLE IF NOT EXISTS consequence_passport_issuance_envelopes_v1 (
                    tenant_id TEXT NOT NULL,
                    intent_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    envelope_id TEXT NOT NULL,
                    canonical_payload_hash TEXT NOT NULL,
                    envelope_hash TEXT NOT NULL,
                    canonical_envelope_json TEXT NOT NULL,
                    signer_key_id TEXT NOT NULL,
                    trust_bundle_id TEXT NOT NULL,
                    trust_bundle_version TEXT NOT NULL,
                    self_verified_at TEXT NOT NULL,
                    schema_version TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, intent_id),
                    UNIQUE (tenant_id, envelope_id)
                );
                CREATE TABLE IF NOT EXISTS consequence_passport_issuance_failures_v1 (
                    tenant_id TEXT NOT NULL,
                    intent_id TEXT NOT NULL,
                    failure_id TEXT NOT NULL,
                    attempt_count INTEGER NOT NULL,
                    category TEXT NOT NULL,
                    reason_code TEXT NOT NULL,
                    occurred_at TEXT NOT NULL,
                    failure_hash TEXT NOT NULL,
                    schema_version TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, intent_id, failure_id)
                );
                CREATE INDEX IF NOT EXISTS consequence_passport_issuance_claimable_v1
                    ON consequence_passport_issuance_intents_v1 (
                        tenant_id, status, next_attempt_at, lease_expires_at, created_at
                    );
                """
            )

    def enqueue(
        self,
        *,
        tenant_id: str,
        action_id: str,
        expected_verified_state_version: int,
        assurance_profile_binding_hash: str,
        canonical_snapshot_hash: str,
        canonical_payload_hash: str,
        canonical_payload_json: str,
    ) -> ConsequencePassportIssuanceIntentV1:
        """Persist exactly one canonical payload for a bound action identity.

        No signer, generic document, external source, state transition, or
        caller-supplied profile object is accepted at this boundary.
        """

        tenant = _identifier(tenant_id, "tenant_id")
        action = _identifier(action_id, "action_id")
        version = _positive_int(expected_verified_state_version, "expected_verified_state_version")
        binding_hash = _hash(assurance_profile_binding_hash, "assurance_profile_binding_hash")
        snapshot_hash = _hash(canonical_snapshot_hash, "canonical_snapshot_hash")
        payload_hash = _hash(canonical_payload_hash, "canonical_payload_hash")
        profile_hash = self._bound_profile_hash(
            tenant_id=tenant,
            action_id=action,
            binding_hash=binding_hash,
        )
        intent = ConsequencePassportIssuanceIntentV1(
            tenant_id=tenant,
            action_id=action,
            expected_verified_state_version=version,
            assurance_profile_binding_hash=binding_hash,
            assurance_profile_hash=profile_hash,
            canonical_snapshot_hash=snapshot_hash,
            canonical_payload_hash=payload_hash,
            canonical_payload_json=canonical_payload_json,
            created_at=_now_iso(),
            updated_at=_now_iso(),
        )
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                """
                SELECT * FROM consequence_passport_issuance_intents_v1
                 WHERE tenant_id = ? AND identity_fingerprint = ?
                """,
                (tenant, intent.identity_fingerprint),
            ).fetchone()
            if row is not None:
                existing = _intent_from_row(row)
                if (
                    existing.canonical_payload_hash != intent.canonical_payload_hash
                    or existing.canonical_payload_json != intent.canonical_payload_json
                    or existing.idempotency_fingerprint != intent.idempotency_fingerprint
                ):
                    raise ValueError("consequence_passport_issuance.identity_payload_conflict")
                return existing
            connection.execute(
                """
                INSERT INTO consequence_passport_issuance_intents_v1 (
                    tenant_id, intent_id, action_id, expected_verified_state_version,
                    assurance_profile_binding_hash, assurance_profile_hash,
                    canonical_snapshot_hash, canonical_payload_hash,
                    canonical_payload_json, identity_fingerprint,
                    idempotency_fingerprint, status, worker_id, lease_id,
                    lease_epoch, lease_expires_at, attempt_count, next_attempt_at,
                    completed_at, intervention_reason_code, created_at, updated_at,
                    schema_version
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                _intent_values(intent),
            )
        return intent

    def _bound_profile_hash(self, *, tenant_id: str, action_id: str, binding_hash: str) -> str:
        """Resolve the immutable profile binding already committed for the action."""

        with self._connect() as connection:
            try:
                row = connection.execute(
                    """
                    SELECT binding_hash, profile_hash FROM action_assurance_profile_bindings_v1
                     WHERE tenant_id = ? AND action_id = ?
                    """,
                    (tenant_id, action_id),
                ).fetchone()
            except sqlite3.OperationalError as exc:
                if "no such table" in str(exc).lower():
                    raise ValueError("consequence_passport_issuance.profile_binding_missing") from exc
                raise
        if row is None:
            raise ValueError("consequence_passport_issuance.profile_binding_missing")
        if str(row["binding_hash"]) != binding_hash:
            raise ValueError("consequence_passport_issuance.profile_binding_mismatch")
        return _hash(row["profile_hash"], "bound_profile_hash")

    def intent_for_tenant(self, *, tenant_id: str, intent_id: str) -> ConsequencePassportIssuanceIntentV1:
        tenant = _identifier(tenant_id, "tenant_id")
        intent = _identifier(intent_id, "intent_id")
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM consequence_passport_issuance_intents_v1 WHERE tenant_id = ? AND intent_id = ?",
                (tenant, intent),
            ).fetchone()
        if row is None:
            raise ValueError("consequence_passport_issuance.intent_missing")
        return _intent_from_row(row)

    def intent_for_action_version(
        self,
        *,
        tenant_id: str,
        action_id: str,
        expected_verified_state_version: int,
    ) -> ConsequencePassportIssuanceIntentV1 | None:
        """Return one action/version intent or fail closed on an ambiguity.

        The Passport console must never infer that the newest row is the
        authoritative row: a changed profile binding or snapshot can result in
        multiple frozen identities for the same canonical action version.
        """

        tenant = _identifier(tenant_id, "tenant_id")
        action = _identifier(action_id, "action_id")
        version = _positive_int(expected_verified_state_version, "expected_verified_state_version")
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT * FROM consequence_passport_issuance_intents_v1
                 WHERE tenant_id = ? AND action_id = ?
                   AND expected_verified_state_version = ?
                 ORDER BY intent_id
                """,
                (tenant, action, version),
            ).fetchall()
        if not rows:
            return None
        if len(rows) != 1:
            raise ValueError("consequence_passport_issuance.action_version_ambiguous")
        return _intent_from_row(rows[0])

    def operations_for_tenant(self, *, tenant_id: str, now: str | None = None) -> dict[str, Any]:
        """Return a bounded, tenant-safe issuance posture without work control."""

        tenant = _identifier(tenant_id, "tenant_id")
        current = _parse_iso(now or _now_iso())
        with self._connect() as connection:
            intent_rows = connection.execute(
                """
                SELECT * FROM consequence_passport_issuance_intents_v1
                 WHERE tenant_id = ?
                 ORDER BY created_at, intent_id
                """,
                (tenant,),
            ).fetchall()
            failure_rows = connection.execute(
                """
                SELECT * FROM consequence_passport_issuance_failures_v1
                 WHERE tenant_id = ?
                 ORDER BY occurred_at, failure_id
                """,
                (tenant,),
            ).fetchall()
        intents = [_intent_from_row(row) for row in intent_rows]
        failures = [_failure_from_row(row) for row in failure_rows]
        status_counts = {
            status: sum(1 for intent in intents if intent.status == status)
            for status in (_QUEUED, _CLAIMED, _RETRY_SCHEDULED, _ENVELOPE_RECORDED, _INTERVENTION_REQUIRED)
        }
        pending = [
            intent
            for intent in intents
            if intent.status in {_QUEUED, _CLAIMED, _RETRY_SCHEDULED}
        ]
        oldest = pending[0] if pending else None
        reason_counts: dict[str, int] = {}
        for failure in failures:
            reason_counts[failure.reason_code] = reason_counts.get(failure.reason_code, 0) + 1
        age_seconds = 0
        if oldest is not None:
            age_seconds = max(0, int((current - _parse_iso(oldest.created_at)).total_seconds()))
        return {
            "status_counts": status_counts,
            "oldest_pending": {
                "created_at": oldest.created_at if oldest is not None else "",
                "age_seconds": age_seconds if oldest is not None else None,
            },
            "envelope_count": status_counts[_ENVELOPE_RECORDED],
            "retry_count": sum(1 for failure in failures if failure.category == "RETRY"),
            "intervention_count": status_counts[_INTERVENTION_REQUIRED],
            "reason_code_counts": dict(sorted(reason_counts.items())),
        }

    def claim_next(
        self,
        *,
        tenant_id: str,
        worker_id: str,
        lease_seconds: int = 60,
        now: str | None = None,
    ) -> ConsequencePassportIssuanceIntentV1 | None:
        tenant = _identifier(tenant_id, "tenant_id")
        worker = _identifier(worker_id, "worker_id")
        ttl = _positive_int(lease_seconds, "lease_seconds")
        current = _parse_iso(now or _now_iso())
        current_iso = _iso(current)
        lease_until = _iso(current + timedelta(seconds=ttl))
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                """
                SELECT * FROM consequence_passport_issuance_intents_v1
                 WHERE tenant_id = ? AND (
                    (status IN (?, ?) AND (next_attempt_at = '' OR next_attempt_at <= ?))
                    OR (status = ? AND lease_expires_at != '' AND lease_expires_at <= ?)
                 )
                 ORDER BY created_at, intent_id LIMIT 1
                """,
                (tenant, _QUEUED, _RETRY_SCHEDULED, current_iso, _CLAIMED, current_iso),
            ).fetchone()
            if row is None:
                return None
            previous = _intent_from_row(row)
            if previous.status == _CLAIMED:
                self._append_failure(
                    connection,
                    previous,
                    category="RETRY",
                    reason_code="passport.lease.expired",
                    occurred_at=current_iso,
                )
            lease_id = "lease-" + uuid.uuid4().hex
            connection.execute(
                """
                UPDATE consequence_passport_issuance_intents_v1
                   SET status = ?, worker_id = ?, lease_id = ?, lease_epoch = ?,
                       lease_expires_at = ?, attempt_count = ?, next_attempt_at = '',
                       intervention_reason_code = '', updated_at = ?
                 WHERE tenant_id = ? AND intent_id = ?
                """,
                (
                    _CLAIMED,
                    worker,
                    lease_id,
                    previous.lease_epoch + 1,
                    lease_until,
                    previous.attempt_count + 1,
                    current_iso,
                    tenant,
                    previous.intent_id,
                ),
            )
            updated = connection.execute(
                "SELECT * FROM consequence_passport_issuance_intents_v1 WHERE tenant_id = ? AND intent_id = ?",
                (tenant, previous.intent_id),
            ).fetchone()
        return _intent_from_row(updated)

    def record_retry(
        self,
        *,
        tenant_id: str,
        intent_id: str,
        worker_id: str,
        lease_id: str,
        reason_code: str,
        retry_after_seconds: int,
        now: str | None = None,
    ) -> ConsequencePassportIssuanceIntentV1:
        return self._finish_claim(
            tenant_id=tenant_id,
            intent_id=intent_id,
            worker_id=worker_id,
            lease_id=lease_id,
            reason_code=reason_code,
            category="RETRY",
            now=now,
            retry_after_seconds=retry_after_seconds,
        )

    def record_intervention_required(
        self,
        *,
        tenant_id: str,
        intent_id: str,
        worker_id: str,
        lease_id: str,
        reason_code: str,
        now: str | None = None,
    ) -> ConsequencePassportIssuanceIntentV1:
        return self._finish_claim(
            tenant_id=tenant_id,
            intent_id=intent_id,
            worker_id=worker_id,
            lease_id=lease_id,
            reason_code=reason_code,
            category="INTERVENTION",
            now=now,
            retry_after_seconds=None,
        )

    def _finish_claim(
        self,
        *,
        tenant_id: str,
        intent_id: str,
        worker_id: str,
        lease_id: str,
        reason_code: str,
        category: str,
        now: str | None,
        retry_after_seconds: int | None,
    ) -> ConsequencePassportIssuanceIntentV1:
        tenant = _identifier(tenant_id, "tenant_id")
        intent_key = _identifier(intent_id, "intent_id")
        worker = _identifier(worker_id, "worker_id")
        lease = _identifier(lease_id, "lease_id")
        reason = _reason_code(reason_code)
        current = _parse_iso(now or _now_iso())
        current_iso = _iso(current)
        if category == "RETRY":
            delay = _positive_int(retry_after_seconds, "retry_after_seconds")
            next_attempt = _iso(current + timedelta(seconds=delay))
            status = _RETRY_SCHEDULED
        else:
            next_attempt = ""
            status = _INTERVENTION_REQUIRED
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM consequence_passport_issuance_intents_v1 WHERE tenant_id = ? AND intent_id = ?",
                (tenant, intent_key),
            ).fetchone()
            if row is None:
                raise ValueError("consequence_passport_issuance.intent_missing")
            current_intent = _intent_from_row(row)
            self._assert_active_lease(current_intent, worker_id=worker, lease_id=lease, now=current)
            self._append_failure(
                connection,
                current_intent,
                category=category,
                reason_code=reason,
                occurred_at=current_iso,
            )
            connection.execute(
                """
                UPDATE consequence_passport_issuance_intents_v1
                   SET status = ?, worker_id = '', lease_id = '', lease_expires_at = '',
                       next_attempt_at = ?, intervention_reason_code = ?, updated_at = ?
                 WHERE tenant_id = ? AND intent_id = ?
                """,
                (
                    status,
                    next_attempt,
                    reason if category == "INTERVENTION" else "",
                    current_iso,
                    tenant,
                    intent_key,
                ),
            )
            updated = connection.execute(
                "SELECT * FROM consequence_passport_issuance_intents_v1 WHERE tenant_id = ? AND intent_id = ?",
                (tenant, intent_key),
            ).fetchone()
        return _intent_from_row(updated)

    def persist_self_verified_envelope(
        self,
        *,
        tenant_id: str,
        intent_id: str,
        worker_id: str,
        lease_id: str,
        envelope: Mapping[str, Any],
        now: str | None = None,
    ) -> ConsequencePassportEnvelopeRecordV1:
        """Persist an envelope only after an injected verifier accepts it.

        The callback is no substitute for the later signer/trust implementation;
        it keeps this SQLite ledger testable without owning a private key.  A
        false or failed callback produces a safe intervention record, never an
        unverified envelope.
        """

        tenant = _identifier(tenant_id, "tenant_id")
        intent_key = _identifier(intent_id, "intent_id")
        worker = _identifier(worker_id, "worker_id")
        lease = _identifier(lease_id, "lease_id")
        current = _parse_iso(now or _now_iso())
        current_iso = _iso(current)
        typed_envelope = ConsequencePassportEnvelopeV2.from_mapping(envelope)
        envelope_mapping = typed_envelope.to_dict()
        envelope_json = canonical_consequence_passport_json_v2(envelope_mapping)
        envelope_hash = sha256_consequence_passport_value_v2(envelope_mapping)
        payload_json = canonical_consequence_passport_json_v2(envelope_mapping["payload"])
        if self._envelope_verifier is None:
            raise ValueError("consequence_passport_issuance.self_verification_unavailable")
        try:
            verified = self._envelope_verifier(envelope_mapping) is True
        except Exception:
            verified = False
        if not verified:
            self._record_self_verification_failure(
                tenant_id=tenant,
                intent_id=intent_key,
                worker_id=worker,
                lease_id=lease,
                now=current_iso,
            )
            raise ValueError("consequence_passport_issuance.self_verification_failed")
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM consequence_passport_issuance_intents_v1 WHERE tenant_id = ? AND intent_id = ?",
                (tenant, intent_key),
            ).fetchone()
            if row is None:
                raise ValueError("consequence_passport_issuance.intent_missing")
            intent = _intent_from_row(row)
            existing = connection.execute(
                "SELECT * FROM consequence_passport_issuance_envelopes_v1 WHERE tenant_id = ? AND intent_id = ?",
                (tenant, intent_key),
            ).fetchone()
            if existing is not None:
                stored = _envelope_from_row(existing)
                if stored.envelope_hash != envelope_hash or stored.canonical_envelope_json != envelope_json:
                    raise ValueError("consequence_passport_issuance.envelope_replacement_forbidden")
                return stored
            self._assert_active_lease(intent, worker_id=worker, lease_id=lease, now=current)
            embedded_payload = envelope_mapping["payload"]
            if (
                not isinstance(embedded_payload, Mapping)
                or embedded_payload.get("payload_hash") != intent.canonical_payload_hash
                or payload_json != intent.canonical_payload_json
            ):
                raise ValueError("consequence_passport_issuance.envelope_payload_mismatch")
            signature = envelope_mapping["signature"]
            trust_bundle = envelope_mapping["trust_bundle"]
            record = ConsequencePassportEnvelopeRecordV1(
                tenant_id=tenant,
                action_id=intent.action_id,
                intent_id=intent.intent_id,
                envelope_id=str(envelope_mapping["envelope_id"]),
                canonical_payload_hash=intent.canonical_payload_hash,
                envelope_hash=envelope_hash,
                canonical_envelope_json=envelope_json,
                signer_key_id=str(signature["key_id"]),
                trust_bundle_id=str(trust_bundle["bundle_id"]),
                trust_bundle_version=str(trust_bundle["version"]),
                self_verified_at=current_iso,
            )
            connection.execute(
                """
                INSERT INTO consequence_passport_issuance_envelopes_v1 (
                    tenant_id, intent_id, action_id, envelope_id,
                    canonical_payload_hash, envelope_hash, canonical_envelope_json,
                    signer_key_id, trust_bundle_id, trust_bundle_version,
                    self_verified_at, schema_version
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.tenant_id,
                    record.intent_id,
                    record.action_id,
                    record.envelope_id,
                    record.canonical_payload_hash,
                    record.envelope_hash,
                    record.canonical_envelope_json,
                    record.signer_key_id,
                    record.trust_bundle_id,
                    record.trust_bundle_version,
                    record.self_verified_at,
                    record.schema_version,
                ),
            )
            connection.execute(
                """
                UPDATE consequence_passport_issuance_intents_v1
                   SET status = ?, worker_id = '', lease_id = '', lease_expires_at = '',
                       next_attempt_at = '', completed_at = ?, updated_at = ?
                 WHERE tenant_id = ? AND intent_id = ?
                """,
                (_ENVELOPE_RECORDED, current_iso, current_iso, tenant, intent_key),
            )
        return record

    def _record_self_verification_failure(
        self,
        *,
        tenant_id: str,
        intent_id: str,
        worker_id: str,
        lease_id: str,
        now: str,
    ) -> None:
        try:
            self.record_intervention_required(
                tenant_id=tenant_id,
                intent_id=intent_id,
                worker_id=worker_id,
                lease_id=lease_id,
                reason_code="passport.self_verification_failed",
                now=now,
            )
        except ValueError:
            # A lost/expired lease must not let a stale signer alter another
            # worker's intent.  The primary caller still receives a safe error.
            return

    @staticmethod
    def _assert_active_lease(
        intent: ConsequencePassportIssuanceIntentV1,
        *,
        worker_id: str,
        lease_id: str,
        now: datetime,
    ) -> None:
        if intent.status != _CLAIMED or intent.worker_id != worker_id or intent.lease_id != lease_id:
            raise ValueError("consequence_passport_issuance.lease_not_owned")
        if not intent.lease_expires_at or _parse_iso(intent.lease_expires_at) <= now:
            raise ValueError("consequence_passport_issuance.lease_expired")

    def _append_failure(
        self,
        connection: sqlite3.Connection,
        intent: ConsequencePassportIssuanceIntentV1,
        *,
        category: str,
        reason_code: str,
        occurred_at: str,
    ) -> ConsequencePassportIssuanceFailureV1:
        reason = _reason_code(reason_code)
        material = {
            "tenant_id": intent.tenant_id,
            "intent_id": intent.intent_id,
            "attempt_count": intent.attempt_count,
            "category": category,
            "reason_code": reason,
            "occurred_at": occurred_at,
        }
        failure_hash = sha256_consequence_passport_value_v2(material)
        failure_id = "cpif1_" + failure_hash[7:39]
        failure = ConsequencePassportIssuanceFailureV1(
            failure_id=failure_id,
            failure_hash=failure_hash,
            **material,
        )
        existing = connection.execute(
            """
            SELECT failure_hash FROM consequence_passport_issuance_failures_v1
             WHERE tenant_id = ? AND intent_id = ? AND failure_id = ?
            """,
            (failure.tenant_id, failure.intent_id, failure.failure_id),
        ).fetchone()
        if existing is not None:
            if str(existing["failure_hash"]) != failure.failure_hash:
                raise ValueError("consequence_passport_issuance.failure_identity_conflict")
            return failure
        connection.execute(
            """
            INSERT INTO consequence_passport_issuance_failures_v1 (
                tenant_id, intent_id, failure_id, attempt_count, category,
                reason_code, occurred_at, failure_hash, schema_version
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                failure.tenant_id,
                failure.intent_id,
                failure.failure_id,
                failure.attempt_count,
                failure.category,
                failure.reason_code,
                failure.occurred_at,
                failure.failure_hash,
                failure.schema_version,
            ),
        )
        return failure

    def envelope_for_tenant(self, *, tenant_id: str, intent_id: str) -> ConsequencePassportEnvelopeRecordV1:
        tenant = _identifier(tenant_id, "tenant_id")
        intent = _identifier(intent_id, "intent_id")
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM consequence_passport_issuance_envelopes_v1 WHERE tenant_id = ? AND intent_id = ?",
                (tenant, intent),
            ).fetchone()
        if row is None:
            raise ValueError("consequence_passport_issuance.envelope_missing")
        return _envelope_from_row(row)

    def failure_records(
        self, *, tenant_id: str, intent_id: str
    ) -> tuple[ConsequencePassportIssuanceFailureV1, ...]:
        tenant = _identifier(tenant_id, "tenant_id")
        intent = _identifier(intent_id, "intent_id")
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT * FROM consequence_passport_issuance_failures_v1
                 WHERE tenant_id = ? AND intent_id = ? ORDER BY occurred_at, failure_id
                """,
                (tenant, intent),
            ).fetchall()
        if not rows:
            raise ValueError("consequence_passport_issuance.failure_records_missing")
        return tuple(_failure_from_row(row) for row in rows)


def _intent_values(intent: ConsequencePassportIssuanceIntentV1) -> tuple[Any, ...]:
    return (
        intent.tenant_id,
        intent.intent_id,
        intent.action_id,
        intent.expected_verified_state_version,
        intent.assurance_profile_binding_hash,
        intent.assurance_profile_hash,
        intent.canonical_snapshot_hash,
        intent.canonical_payload_hash,
        intent.canonical_payload_json,
        intent.identity_fingerprint,
        intent.idempotency_fingerprint,
        intent.status,
        intent.worker_id,
        intent.lease_id,
        intent.lease_epoch,
        intent.lease_expires_at,
        intent.attempt_count,
        intent.next_attempt_at,
        intent.completed_at,
        intent.intervention_reason_code,
        intent.created_at,
        intent.updated_at,
        intent.schema_version,
    )


def _intent_from_row(row: sqlite3.Row) -> ConsequencePassportIssuanceIntentV1:
    return ConsequencePassportIssuanceIntentV1(
        tenant_id=row["tenant_id"],
        action_id=row["action_id"],
        expected_verified_state_version=int(row["expected_verified_state_version"]),
        assurance_profile_binding_hash=row["assurance_profile_binding_hash"],
        assurance_profile_hash=row["assurance_profile_hash"],
        canonical_snapshot_hash=row["canonical_snapshot_hash"],
        canonical_payload_hash=row["canonical_payload_hash"],
        canonical_payload_json=row["canonical_payload_json"],
        identity_fingerprint=row["identity_fingerprint"],
        idempotency_fingerprint=row["idempotency_fingerprint"],
        intent_id=row["intent_id"],
        status=row["status"],
        worker_id=row["worker_id"],
        lease_id=row["lease_id"],
        lease_epoch=int(row["lease_epoch"]),
        lease_expires_at=row["lease_expires_at"],
        attempt_count=int(row["attempt_count"]),
        next_attempt_at=row["next_attempt_at"],
        completed_at=row["completed_at"],
        intervention_reason_code=row["intervention_reason_code"],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
        schema_version=row["schema_version"],
    )


def _envelope_from_row(row: sqlite3.Row) -> ConsequencePassportEnvelopeRecordV1:
    return ConsequencePassportEnvelopeRecordV1(
        tenant_id=row["tenant_id"],
        action_id=row["action_id"],
        intent_id=row["intent_id"],
        envelope_id=row["envelope_id"],
        canonical_payload_hash=row["canonical_payload_hash"],
        envelope_hash=row["envelope_hash"],
        canonical_envelope_json=row["canonical_envelope_json"],
        signer_key_id=row["signer_key_id"],
        trust_bundle_id=row["trust_bundle_id"],
        trust_bundle_version=row["trust_bundle_version"],
        self_verified_at=row["self_verified_at"],
        schema_version=row["schema_version"],
    )


def _failure_from_row(row: sqlite3.Row) -> ConsequencePassportIssuanceFailureV1:
    return ConsequencePassportIssuanceFailureV1(
        failure_id=row["failure_id"],
        tenant_id=row["tenant_id"],
        intent_id=row["intent_id"],
        attempt_count=int(row["attempt_count"]),
        category=row["category"],
        reason_code=row["reason_code"],
        occurred_at=row["occurred_at"],
        failure_hash=row["failure_hash"],
        schema_version=row["schema_version"],
    )


__all__ = [
    "CONSEQUENCE_PASSPORT_ISSUANCE_LEDGER_SCHEMA_VERSION",
    "ConsequencePassportEnvelopeRecordV1",
    "ConsequencePassportIssuanceFailureV1",
    "ConsequencePassportIssuanceIntentV1",
    "SQLiteConsequencePassportIssuanceLedger",
]
