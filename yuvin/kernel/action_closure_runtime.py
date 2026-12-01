"""Leased, fail-closed consequence closure owners.

This module deliberately keeps source observation separate from lifecycle
decisions. Readers may report source facts; only the canonical readback and
delayed-consequence services may request lifecycle transitions.
"""
from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

from yuvin.kernel.action_command_contracts import (
    ActionCommandKind,
    ActionCommandRequest,
    TrustedActionPrincipal,
)
from yuvin.kernel.action_command_work import (
    ActionCommandWorkRequest,
    SQLiteActionCommandWorkQueue,
)
from yuvin.kernel.action_delayed_consequences import (
    CompensationChildActionCommand,
    CompensationClaimCommand,
    CompensationFailureCommand,
    CompensationResolutionCommand,
    ExistingCompensationChildLinkCommand,
    SettlementObligationCommand,
    SettlementPollCommand,
)
from yuvin.kernel.action_lifecycle import ActionState, ConnectorAttemptStatus
from yuvin.kernel.action_read_models import canonical_payload_hash
from yuvin.kernel.action_proposal_intake_contracts import (
    UntrustedActionProposalCandidateV1,
)
from yuvin.kernel.action_readback_transitions import ReadbackTransitionCommand
from yuvin.kernel.action_transition_service import StoredActionRecord
from yuvin.kernel.readback import ReadbackDecision
from yuvin.kernel.stable_identity import stable_id


ACTION_CLOSURE_RUNTIME_SCHEMA_VERSION = "yuvin.action_closure_runtime.v1"
OUTCOME_OBSERVATION_SCHEMA_VERSION = "yuvin.outcome_observation.v2"
CLOSURE_DIMENSIONS_SCHEMA_VERSION = "yuvin.closure_dimensions.v1"
RECOVERY_CLASSES = frozenset(
    {
        "NO_EFFECT_PROVEN",
        "EFFECT_CONFIRMED",
        "EFFECT_POSSIBLE_UNKNOWN",
        "PARTIAL_EFFECT",
        "DIVERGED_FROM_INTENT",
        "SETTLEMENT_LAG",
        "SOURCE_UNAVAILABLE",
        "SOURCE_CONTRADICTORY",
        "COMPENSATION_UNAVAILABLE",
        "IRREVERSIBLE_EFFECT",
    }
)
REVERSIBILITY_CLASSES = frozenset(
    {"reversible", "partially_reversible", "mitigatable", "irreversible"}
)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_iso(value: str) -> datetime:
    text = str(value or "").strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _canonical_hash(payload: Mapping[str, Any]) -> str:
    return canonical_payload_hash(dict(payload))


@dataclass(frozen=True)
class OutcomeObservationV2:
    tenant_id: str
    action_id: str
    action_state_version: int
    effect_id: str
    attempt_id: str
    operation_id: str
    commit_token: str
    readback_plan_id: str
    source_system: str
    source_reader_release_id: str
    decision_id: str
    verification_status: str
    consistency_status: str
    observed_facts: Mapping[str, Any]
    source_cursor: str = ""
    observed_at: str = ""
    observation_id: str = ""
    observation_hash: str = ""
    schema_version: str = OUTCOME_OBSERVATION_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.schema_version != OUTCOME_OBSERVATION_SCHEMA_VERSION:
            raise ValueError("outcome_observation_schema_version_mismatch")
        for name in (
            "tenant_id",
            "action_id",
            "effect_id",
            "attempt_id",
            "operation_id",
            "commit_token",
            "readback_plan_id",
            "source_system",
            "source_reader_release_id",
            "decision_id",
            "verification_status",
            "consistency_status",
        ):
            value = str(getattr(self, name) or "").strip()
            if not value:
                raise ValueError(f"{name} is required")
            object.__setattr__(self, name, value)
        if int(self.action_state_version) < 1:
            raise ValueError("action_state_version must be positive")
        object.__setattr__(self, "action_state_version", int(self.action_state_version))
        object.__setattr__(self, "observed_facts", dict(self.observed_facts or {}))
        object.__setattr__(self, "source_cursor", str(self.source_cursor or "").strip())
        observed_at = str(self.observed_at or "").strip() or _now_iso()
        _parse_iso(observed_at)
        object.__setattr__(self, "observed_at", observed_at)
        material = self._hash_material()
        expected_hash = _canonical_hash(material)
        claimed_hash = str(self.observation_hash or "").strip()
        if claimed_hash and claimed_hash != expected_hash:
            raise ValueError("observation_hash_mismatch")
        object.__setattr__(self, "observation_hash", expected_hash)
        expected_id = stable_id("outcome_observation", material, n=24)
        claimed_id = str(self.observation_id or "").strip()
        if claimed_id and claimed_id != expected_id:
            raise ValueError("observation_id_mismatch")
        object.__setattr__(self, "observation_id", expected_id)

    def _hash_material(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "tenant_id": self.tenant_id,
            "action_id": self.action_id,
            "action_state_version": self.action_state_version,
            "effect_id": self.effect_id,
            "attempt_id": self.attempt_id,
            "operation_id": self.operation_id,
            "commit_token": self.commit_token,
            "readback_plan_id": self.readback_plan_id,
            "source_system": self.source_system,
            "source_reader_release_id": self.source_reader_release_id,
            "decision_id": self.decision_id,
            "verification_status": self.verification_status,
            "consistency_status": self.consistency_status,
            "observed_facts": dict(self.observed_facts),
            "source_cursor": self.source_cursor,
            "observed_at": self.observed_at,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            **self._hash_material(),
            "observation_id": self.observation_id,
            "observation_hash": self.observation_hash,
        }

    @classmethod
    def from_readback_decision(
        cls,
        *,
        attempt: Mapping[str, Any],
        action_state_version: int,
        reader_release_id: str,
        decision: ReadbackDecision,
    ) -> "OutcomeObservationV2":
        return cls(
            tenant_id=str(attempt.get("tenant_id") or ""),
            action_id=str(attempt.get("action_id") or ""),
            action_state_version=action_state_version,
            effect_id=str(attempt.get("effect_id") or ""),
            attempt_id=str(attempt.get("attempt_id") or ""),
            operation_id=str(attempt.get("operation_id") or ""),
            commit_token=str(attempt.get("idempotency_key") or ""),
            readback_plan_id=str(attempt.get("readback_plan_id") or ""),
            source_system=str(attempt.get("source_system") or ""),
            source_reader_release_id=reader_release_id,
            decision_id=decision.decision_id,
            verification_status=decision.verification_status or "unknown",
            consistency_status=decision.consistency_status or "unknown",
            observed_facts={
                "observed": bool(decision.observed),
                "commit_token_observed": bool(decision.commit_token_observed),
                "state": dict(decision.state or {}),
                "reason": str(decision.reason or ""),
                "needs_compensation": bool(decision.needs_compensation),
            },
            source_cursor=str((decision.metadata or {}).get("source_cursor") or ""),
            observed_at=decision.created_at,
        )


@dataclass(frozen=True)
class ClosureDimensionSnapshotV1:
    tenant_id: str
    action_id: str
    action_state_version: int
    dispatch: str
    reality: str
    remedy: str
    obligation: str
    uncertainty_class: str
    source_observation_id: str = ""
    updated_at: str = ""
    snapshot_hash: str = ""
    schema_version: str = CLOSURE_DIMENSIONS_SCHEMA_VERSION

    def __post_init__(self) -> None:
        allowed = {
            "dispatch": {"not_sent", "prepared", "dispatch_started", "response_observed", "ambiguous"},
            "reality": {"unobserved", "lagging", "consistent", "conflicting", "diverged", "confirmed"},
            "remedy": {"none", "proposed", "authorized", "executing", "verified", "failed", "impossible"},
            "obligation": {"none", "open", "due", "breached", "closed", "closed_with_residual"},
        }
        for name in ("tenant_id", "action_id", "uncertainty_class"):
            value = str(getattr(self, name) or "").strip()
            if not value:
                raise ValueError(f"{name} is required")
            object.__setattr__(self, name, value)
        for name, values in allowed.items():
            value = str(getattr(self, name) or "").strip()
            if value not in values:
                raise ValueError(f"unknown closure {name}")
            object.__setattr__(self, name, value)
        if int(self.action_state_version) < 1:
            raise ValueError("action_state_version must be positive")
        object.__setattr__(self, "action_state_version", int(self.action_state_version))
        object.__setattr__(
            self,
            "source_observation_id",
            str(self.source_observation_id or "").strip(),
        )
        updated_at = str(self.updated_at or "").strip() or _now_iso()
        _parse_iso(updated_at)
        object.__setattr__(self, "updated_at", updated_at)
        expected = _canonical_hash(self._hash_material())
        claimed = str(self.snapshot_hash or "").strip()
        if claimed and claimed != expected:
            raise ValueError("closure_dimension_hash_mismatch")
        object.__setattr__(self, "snapshot_hash", expected)

    def _hash_material(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "tenant_id": self.tenant_id,
            "action_id": self.action_id,
            "action_state_version": self.action_state_version,
            "dispatch": self.dispatch,
            "reality": self.reality,
            "remedy": self.remedy,
            "obligation": self.obligation,
            "uncertainty_class": self.uncertainty_class,
            "source_observation_id": self.source_observation_id,
            "updated_at": self.updated_at,
        }

    def to_dict(self) -> dict[str, Any]:
        return {**self._hash_material(), "snapshot_hash": self.snapshot_hash}


class SQLiteClosureEvidenceStore:
    """Immutable source observations plus versioned independent closure dimensions."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS action_outcome_observations_v2 (
                    tenant_id TEXT NOT NULL,
                    observation_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    action_state_version INTEGER NOT NULL,
                    observation_hash TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    observed_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, observation_id)
                );
                CREATE INDEX IF NOT EXISTS idx_outcome_observation_action_v2
                    ON action_outcome_observations_v2 (
                        tenant_id, action_id, observed_at, observation_id
                    );
                CREATE TABLE IF NOT EXISTS action_closure_dimensions_v1 (
                    tenant_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    action_state_version INTEGER NOT NULL,
                    snapshot_hash TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, action_id, action_state_version, snapshot_hash)
                );
                """
            )

    @contextmanager
    def _connect(self):
        connection = sqlite3.connect(self.path, timeout=30.0)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout = 5000")
        try:
            yield connection
        except Exception:
            connection.rollback()
            raise
        else:
            connection.commit()
        finally:
            connection.close()

    def record_observation(self, observation: OutcomeObservationV2) -> dict[str, Any]:
        if not isinstance(observation, OutcomeObservationV2):
            raise TypeError("observation must be OutcomeObservationV2")
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                """
                SELECT * FROM action_outcome_observations_v2
                 WHERE tenant_id = ? AND observation_id = ?
                """,
                (observation.tenant_id, observation.observation_id),
            ).fetchone()
            if existing is not None:
                if (
                    existing["action_id"] != observation.action_id
                    or existing["observation_hash"] != observation.observation_hash
                ):
                    raise ValueError("outcome observation identity drift")
                return {**observation.to_dict(), "idempotent_replay": True}
            connection.execute(
                """
                INSERT INTO action_outcome_observations_v2 (
                    tenant_id, observation_id, action_id, action_state_version,
                    observation_hash, payload_json, observed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    observation.tenant_id,
                    observation.observation_id,
                    observation.action_id,
                    observation.action_state_version,
                    observation.observation_hash,
                    json.dumps(
                        observation.to_dict(),
                        ensure_ascii=True,
                        sort_keys=True,
                        separators=(",", ":"),
                    ),
                    observation.observed_at,
                ),
            )
        return {**observation.to_dict(), "idempotent_replay": False}

    def latest_observation(
        self,
        tenant_id: str,
        action_id: str,
    ) -> OutcomeObservationV2 | None:
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT payload_json FROM action_outcome_observations_v2
                 WHERE tenant_id = ? AND action_id = ?
                 ORDER BY observed_at DESC, observation_id DESC
                 LIMIT 1
                """,
                (str(tenant_id or "").strip(), str(action_id or "").strip()),
            ).fetchone()
        return OutcomeObservationV2(**json.loads(row["payload_json"])) if row else None

    def record_dimensions(
        self,
        snapshot: ClosureDimensionSnapshotV1,
    ) -> ClosureDimensionSnapshotV1:
        if not isinstance(snapshot, ClosureDimensionSnapshotV1):
            raise TypeError("snapshot must be ClosureDimensionSnapshotV1")
        with self._connect() as connection:
            connection.execute(
                """
                INSERT OR IGNORE INTO action_closure_dimensions_v1 (
                    tenant_id, action_id, action_state_version, snapshot_hash,
                    payload_json, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    snapshot.tenant_id,
                    snapshot.action_id,
                    snapshot.action_state_version,
                    snapshot.snapshot_hash,
                    json.dumps(
                        snapshot.to_dict(),
                        ensure_ascii=True,
                        sort_keys=True,
                        separators=(",", ":"),
                    ),
                    snapshot.updated_at,
                ),
            )
        return snapshot

    def latest_dimensions(
        self,
        tenant_id: str,
        action_id: str,
    ) -> ClosureDimensionSnapshotV1 | None:
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT payload_json FROM action_closure_dimensions_v1
                 WHERE tenant_id = ? AND action_id = ?
                 ORDER BY action_state_version DESC, updated_at DESC, snapshot_hash DESC
                 LIMIT 1
                """,
                (str(tenant_id or "").strip(), str(action_id or "").strip()),
            ).fetchone()
        return ClosureDimensionSnapshotV1(**json.loads(row["payload_json"])) if row else None


@dataclass(frozen=True)
class SourceObservationRequestV2:
    tenant_id: str
    action_id: str
    action_state_version: int
    attempt_id: str
    connector_id: str
    operation_id: str
    effect_id: str
    commit_token: str
    request_hash: str
    readback_plan_id: str
    source_system: str
    reader_release_id: str

    def __post_init__(self) -> None:
        for name in (
            "tenant_id",
            "action_id",
            "attempt_id",
            "connector_id",
            "operation_id",
            "effect_id",
            "commit_token",
            "request_hash",
            "readback_plan_id",
            "source_system",
            "reader_release_id",
        ):
            value = str(getattr(self, name) or "").strip()
            if not value:
                raise ValueError(f"{name} is required")
            object.__setattr__(self, name, value)
        if int(self.action_state_version) < 1:
            raise ValueError("action_state_version must be positive")
        object.__setattr__(self, "action_state_version", int(self.action_state_version))


@dataclass(frozen=True)
class _SourceReaderRegistration:
    connector_id: str
    source_system: str
    readback_plan_id: str
    release_id: str
    reader: Callable[[SourceObservationRequestV2], ReadbackDecision]


class TrustedSourceReaderRegistry:
    """Exact connector/source/plan registry; static brand matches grant nothing."""

    def __init__(self) -> None:
        self._readers: dict[tuple[str, str, str], _SourceReaderRegistration] = {}

    def register(
        self,
        *,
        connector_id: str,
        source_system: str,
        readback_plan_id: str,
        release_id: str,
        reader: Callable[[SourceObservationRequestV2], ReadbackDecision],
    ) -> None:
        values = tuple(
            str(value or "").strip()
            for value in (connector_id, source_system, readback_plan_id)
        )
        normalized_release = str(release_id or "").strip()
        if any(not value for value in values) or not normalized_release:
            raise ValueError("source reader identity is incomplete")
        if not callable(reader):
            raise TypeError("reader must be callable")
        key = (values[0], values[1], values[2])
        registration = _SourceReaderRegistration(
            connector_id=values[0],
            source_system=values[1],
            readback_plan_id=values[2],
            release_id=normalized_release,
            reader=reader,
        )
        existing = self._readers.get(key)
        if existing is not None and (
            existing.release_id != registration.release_id
            or existing.reader is not registration.reader
        ):
            raise ValueError("source reader registration drift")
        self._readers[key] = registration

    def observe_with_release(
        self,
        attempt: dict[str, Any],
        *,
        action_state_version: int,
    ) -> tuple[ReadbackDecision, str]:
        key = (
            str(attempt.get("connector_id") or "").strip(),
            str(attempt.get("source_system") or "").strip(),
            str(attempt.get("readback_plan_id") or "").strip(),
        )
        registration = self._readers.get(key)
        if registration is None:
            raise LookupError("trusted source reader unavailable")
        request = SourceObservationRequestV2(
            tenant_id=str(attempt.get("tenant_id") or ""),
            action_id=str(attempt.get("action_id") or ""),
            action_state_version=action_state_version,
            attempt_id=str(attempt.get("attempt_id") or ""),
            connector_id=key[0],
            operation_id=str(attempt.get("operation_id") or ""),
            effect_id=str(attempt.get("effect_id") or ""),
            commit_token=str(attempt.get("idempotency_key") or ""),
            request_hash=str(attempt.get("request_hash") or ""),
            readback_plan_id=key[2],
            source_system=key[1],
            reader_release_id=registration.release_id,
        )
        decision = registration.reader(request)
        if not isinstance(decision, ReadbackDecision):
            raise TypeError("source reader must return ReadbackDecision")
        if decision.source_system != request.source_system:
            raise ValueError("source reader returned a different source system")
        if decision.plan_id != request.readback_plan_id:
            raise ValueError("source reader returned a different readback plan")
        return decision, registration.release_id

    def observe(self, attempt: dict[str, Any], *, action_state_version: int) -> ReadbackDecision:
        decision, _release_id = self.observe_with_release(
            attempt,
            action_state_version=action_state_version,
        )
        return decision

    @property
    def registration_count(self) -> int:
        return len(self._readers)


class SQLiteRecoveryCaseStore:
    """Durable uncertainty cases; opening a case never changes action truth."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS action_recovery_cases_v1 (
                    tenant_id TEXT NOT NULL,
                    recovery_case_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    effect_id TEXT NOT NULL,
                    attempt_id TEXT NOT NULL,
                    state_version INTEGER NOT NULL,
                    recovery_class TEXT NOT NULL,
                    reason_code TEXT NOT NULL,
                    next_safe_step TEXT NOT NULL,
                    automatic_retry_permitted INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    details_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, recovery_case_id)
                )
                """
            )

    @contextmanager
    def _connect(self):
        connection = sqlite3.connect(self.path, timeout=30.0)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout = 5000")
        try:
            yield connection
        except Exception:
            connection.rollback()
            raise
        else:
            connection.commit()
        finally:
            connection.close()

    def open(
        self,
        *,
        tenant_id: str,
        action_id: str,
        effect_id: str,
        attempt_id: str,
        state_version: int,
        recovery_class: str,
        reason_code: str,
        next_safe_step: str,
        automatic_retry_permitted: bool = False,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        normalized_class = str(recovery_class or "").strip().upper()
        if normalized_class not in RECOVERY_CLASSES:
            raise ValueError("unknown recovery_class")
        values = {
            "tenant_id": str(tenant_id or "").strip(),
            "action_id": str(action_id or "").strip(),
            "effect_id": str(effect_id or "").strip(),
            "attempt_id": str(attempt_id or "").strip(),
            "state_version": int(state_version),
            "recovery_class": normalized_class,
            "reason_code": str(reason_code or "").strip(),
            "next_safe_step": str(next_safe_step or "").strip(),
        }
        if any(not str(value) for value in values.values()) or values["state_version"] < 1:
            raise ValueError("recovery case identity is incomplete")
        case_id = stable_id(
            "action_recovery_case",
            {
                "tenant_id": values["tenant_id"],
                "action_id": values["action_id"],
                "effect_id": values["effect_id"],
                "attempt_id": values["attempt_id"],
                "recovery_class": normalized_class,
            },
            n=24,
        )
        details_hash = canonical_payload_hash(dict(details or {}))
        now = _now_iso()
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                """
                SELECT * FROM action_recovery_cases_v1
                 WHERE tenant_id = ? AND recovery_case_id = ?
                """,
                (values["tenant_id"], case_id),
            ).fetchone()
            if existing is not None:
                if (
                    existing["action_id"] != values["action_id"]
                    or existing["effect_id"] != values["effect_id"]
                    or existing["attempt_id"] != values["attempt_id"]
                    or existing["recovery_class"] != normalized_class
                ):
                    raise ValueError("recovery case identity drift")
                return self._from_row(existing)
            connection.execute(
                """
                INSERT INTO action_recovery_cases_v1 (
                    tenant_id, recovery_case_id, action_id, effect_id,
                    attempt_id, state_version, recovery_class, reason_code,
                    next_safe_step, automatic_retry_permitted, status,
                    details_hash, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, ?)
                """,
                (
                    values["tenant_id"],
                    case_id,
                    values["action_id"],
                    values["effect_id"],
                    values["attempt_id"],
                    values["state_version"],
                    normalized_class,
                    values["reason_code"],
                    values["next_safe_step"],
                    int(bool(automatic_retry_permitted)),
                    details_hash,
                    now,
                    now,
                ),
            )
            row = connection.execute(
                """
                SELECT * FROM action_recovery_cases_v1
                 WHERE tenant_id = ? AND recovery_case_id = ?
                """,
                (values["tenant_id"], case_id),
            ).fetchone()
        return self._from_row(row)

    def get(self, tenant_id: str, recovery_case_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT * FROM action_recovery_cases_v1
                 WHERE tenant_id = ? AND recovery_case_id = ?
                """,
                (str(tenant_id or "").strip(), str(recovery_case_id or "").strip()),
            ).fetchone()
        return self._from_row(row) if row is not None else None

    def list_for_action(
        self,
        tenant_id: str,
        action_id: str,
    ) -> tuple[dict[str, Any], ...]:
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT * FROM action_recovery_cases_v1
                 WHERE tenant_id = ? AND action_id = ?
                 ORDER BY created_at, recovery_case_id
                """,
                (
                    str(tenant_id or "").strip(),
                    str(action_id or "").strip(),
                ),
            ).fetchall()
        return tuple(self._from_row(row) for row in rows)

    @staticmethod
    def _from_row(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "tenant_id": row["tenant_id"],
            "recovery_case_id": row["recovery_case_id"],
            "action_id": row["action_id"],
            "effect_id": row["effect_id"],
            "attempt_id": row["attempt_id"],
            "state_version": int(row["state_version"]),
            "recovery_class": row["recovery_class"],
            "reason_code": row["reason_code"],
            "next_safe_step": row["next_safe_step"],
            "automatic_retry_permitted": bool(row["automatic_retry_permitted"]),
            "status": row["status"],
            "details_hash": row["details_hash"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }


@dataclass(frozen=True)
class CompensationProgramV2:
    connector_id: str
    parent_action_type: str
    program_id: str
    reversibility_class: str
    child_action_type: str
    target_hash: str
    parameters_hash: str
    intent_fingerprint: str
    scope_id: str
    child_connector_id: str = ""
    target_claim: Mapping[str, Any] = field(default_factory=dict)
    parameters_claim: Mapping[str, Any] = field(default_factory=dict)
    evidence_handles: tuple[str, ...] = ()
    capability_mode: str = "adapter"
    max_attempts: int = 1

    def __post_init__(self) -> None:
        for name in (
            "connector_id",
            "parent_action_type",
            "program_id",
            "reversibility_class",
            "child_action_type",
            "target_hash",
            "parameters_hash",
            "intent_fingerprint",
            "scope_id",
            "capability_mode",
        ):
            value = str(getattr(self, name) or "").strip()
            if not value:
                raise ValueError(f"{name} is required")
            object.__setattr__(self, name, value)
        if self.reversibility_class not in REVERSIBILITY_CLASSES:
            raise ValueError("unknown reversibility_class")
        if self.reversibility_class == "irreversible":
            raise ValueError("irreversible effects cannot have a compensation child program")
        if self.capability_mode not in {"manual", "adapter"}:
            raise ValueError("capability_mode must be manual or adapter")
        if int(self.max_attempts) < 1:
            raise ValueError("max_attempts must be positive")
        object.__setattr__(self, "max_attempts", int(self.max_attempts))
        object.__setattr__(
            self,
            "child_connector_id",
            str(self.child_connector_id or "").strip() or self.connector_id,
        )
        object.__setattr__(self, "target_claim", dict(self.target_claim or {}))
        object.__setattr__(
            self,
            "parameters_claim",
            dict(self.parameters_claim or {}),
        )
        object.__setattr__(
            self,
            "evidence_handles",
            tuple(
                str(item or "").strip()
                for item in self.evidence_handles or ()
                if str(item or "").strip()
            ),
        )
        if bool(self.target_claim) != bool(self.parameters_claim):
            raise ValueError(
                "target_claim and parameters_claim must be supplied together"
            )
        if self.target_claim:
            if canonical_payload_hash(dict(self.target_claim)) != self.target_hash:
                raise ValueError("compensation target_hash mismatch")
            if (
                canonical_payload_hash(dict(self.parameters_claim))
                != self.parameters_hash
            ):
                raise ValueError("compensation parameters_hash mismatch")


class CompensationProgramRegistry:
    def __init__(self) -> None:
        self._programs: dict[tuple[str, str], CompensationProgramV2] = {}

    def register(self, program: CompensationProgramV2) -> None:
        if not isinstance(program, CompensationProgramV2):
            raise TypeError("program must be CompensationProgramV2")
        key = (program.connector_id, program.parent_action_type)
        existing = self._programs.get(key)
        if existing is not None and existing != program:
            raise ValueError("compensation program drift")
        self._programs[key] = program

    def resolve(self, connector_id: str, parent_action_type: str) -> CompensationProgramV2 | None:
        return self._programs.get(
            (str(connector_id or "").strip(), str(parent_action_type or "").strip())
        )

    @property
    def program_count(self) -> int:
        return len(self._programs)


def _readback_decision_targets_verified(decision: ReadbackDecision) -> bool:
    """Mirror the canonical readback service's narrow VERIFIED predicate.

    The optional Passport reconciliation gate must not turn a valid
    settlement-pending or compensation-required decision into a recovery
    case. It therefore runs only for the same fully source-bound outcome that
    the canonical transition service would otherwise map to ``VERIFIED``.
    """

    return (
        str(decision.verification_status or "").strip().lower()
        in {"readback_verified", "verified", "source_of_truth_verified"}
        and bool(decision.observed)
        and bool(decision.commit_token_observed)
        and str(decision.consistency_status or "").strip().lower()
        == "consistent"
    )


class CanonicalReadbackRetryKernel:
    worker_id = "readback_kernel:closure-v1"

    def __init__(
        self,
        *,
        action_store: Any,
        readback_service: Any,
        source_readers: TrustedSourceReaderRegistry,
        recovery_cases: SQLiteRecoveryCaseStore,
        closure_evidence: SQLiteClosureEvidenceStore | None = None,
        reconciliation_gate: Any | None = None,
    ) -> None:
        if reconciliation_gate is not None and not callable(
            getattr(reconciliation_gate, "assert_verified_transition", None)
        ):
            raise TypeError(
                "reconciliation_gate must expose assert_verified_transition"
            )
        self._action_store = action_store
        self._readback_service = readback_service
        self._source_readers = source_readers
        self._recovery_cases = recovery_cases
        self._closure_evidence = closure_evidence
        self._reconciliation_gate = reconciliation_gate

    def execute(
        self,
        *,
        work: ActionCommandWorkRequest,
        command: ActionCommandRequest,
        record: StoredActionRecord,
    ) -> dict[str, Any]:
        attempt = self._latest_attempt(command.tenant_id, command.action_id)
        if attempt is None:
            return self._recover(
                command=command,
                record=record,
                attempt={"effect_id": "unknown", "attempt_id": "unknown"},
                recovery_class="EFFECT_POSSIBLE_UNKNOWN",
                reason_code="connector_attempt_missing",
                next_safe_step="operator_reconstruct_attempt",
            )
        if str(attempt.get("dispatch_status") or "") != ConnectorAttemptStatus.READBACK_REQUIRED.value:
            return self._recover(
                command=command,
                record=record,
                attempt=attempt,
                recovery_class="EFFECT_POSSIBLE_UNKNOWN",
                reason_code="attempt_not_ready_for_readback",
                next_safe_step="inspect_connector_attempt",
            )
        if record.state != ActionState.READBACK_PENDING:
            return self._recover(
                command=command,
                record=record,
                attempt=attempt,
                recovery_class="SETTLEMENT_LAG",
                reason_code="settlement_worker_required",
                next_safe_step="lease_settlement_obligation",
            )
        try:
            decision, reader_release_id = self._source_readers.observe_with_release(
                attempt,
                action_state_version=int(record.state_version),
            )
        except LookupError:
            return self._recover(
                command=command,
                record=record,
                attempt=attempt,
                recovery_class="SOURCE_UNAVAILABLE",
                reason_code="trusted_source_reader_unavailable",
                next_safe_step="configure_qualified_source_reader",
            )
        except Exception as exc:
            return self._recover(
                command=command,
                record=record,
                attempt=attempt,
                recovery_class="SOURCE_CONTRADICTORY",
                reason_code=f"source_observation_rejected:{type(exc).__name__}",
                next_safe_step="inspect_source_reader",
            )
        observation = OutcomeObservationV2.from_readback_decision(
            attempt=attempt,
            action_state_version=int(record.state_version),
            reader_release_id=reader_release_id,
            decision=decision,
        )
        reconciliation_decision = None
        if (
            self._reconciliation_gate is not None
            and _readback_decision_targets_verified(decision)
        ):
            try:
                reconciliation_decision = self._reconciliation_gate.assert_verified_transition(
                    tenant_id=command.tenant_id,
                    action_id=command.action_id,
                    state_version=int(record.state_version),
                    attempt=attempt,
                )
            except Exception:
                return self._recover(
                    command=command,
                    record=record,
                    attempt=attempt,
                    recovery_class="SOURCE_CONTRADICTORY",
                    reason_code="passport_reconciliation_required",
                    next_safe_step="persist_profile_reconciliation",
                )
        if self._closure_evidence is not None:
            self._closure_evidence.record_observation(observation)
        result = self._readback_service.apply(
            ReadbackTransitionCommand(
                tenant_id=command.tenant_id,
                action_id=command.action_id,
                expected_state_version=int(record.state_version),
                effect_id=str(attempt["effect_id"]),
                operation_id=str(attempt["operation_id"]),
                commit_token=str(attempt["idempotency_key"]),
                readback_plan_id=str(attempt["readback_plan_id"]),
                source_system=str(attempt["source_system"]),
                decision=decision,
                attempt_id=str(attempt["attempt_id"]),
                trusted_source_systems=(str(attempt["source_system"]),),
                command_id=stable_id(
                    "closure_readback_command",
                    {
                        "work_id": work.work_id,
                        "attempt_id": attempt["attempt_id"],
                        "decision_id": decision.decision_id,
                    },
                    n=24,
                ),
            )
        )
        canonical_state = getattr(getattr(result, "record", None), "state", record.state)
        if isinstance(canonical_state, ActionState):
            canonical_state = canonical_state.value
        if self._closure_evidence is not None:
            self._closure_evidence.record_dimensions(
                _closure_dimensions_for_decision(
                    tenant_id=command.tenant_id,
                    action_id=command.action_id,
                    action_state_version=int(
                        getattr(
                            getattr(result, "record", None),
                            "state_version",
                            record.state_version,
                        )
                    ),
                    canonical_state=str(canonical_state),
                    decision=decision,
                    observation_id=observation.observation_id,
                    reconciliation_verified=bool(
                        getattr(reconciliation_decision, "verified", False)
                    ),
                )
            )
        return {
            "schema_version": ACTION_CLOSURE_RUNTIME_SCHEMA_VERSION,
            "owner_invoked": True,
            "owner_service": "readback_kernel",
            "canonical_transition_applied": bool(getattr(result, "applied", False)),
            "canonical_state": str(canonical_state),
            "canonical_state_version": int(
                getattr(getattr(result, "record", None), "state_version", record.state_version)
            ),
            "pending_reason": str(getattr(result, "pending_reason", "") or ""),
            "receipt_id": str(getattr(result, "receipt_id", "") or ""),
            "source_reader_count": self._source_readers.registration_count,
            "success_state_claimed": False,
        }

    def _latest_attempt(self, tenant_id: str, action_id: str) -> dict[str, Any] | None:
        getter = getattr(self._action_store, "latest_connector_attempt_for_action_v2", None)
        if not callable(getter):
            raise ValueError("closure action store must expose latest connector attempt")
        attempt = getter(tenant_id, action_id)
        return dict(attempt) if attempt is not None else None

    def _recover(
        self,
        *,
        command: ActionCommandRequest,
        record: StoredActionRecord,
        attempt: dict[str, Any],
        recovery_class: str,
        reason_code: str,
        next_safe_step: str,
    ) -> dict[str, Any]:
        case = self._recovery_cases.open(
            tenant_id=command.tenant_id,
            action_id=command.action_id,
            effect_id=str(attempt.get("effect_id") or "unknown"),
            attempt_id=str(attempt.get("attempt_id") or "unknown"),
            state_version=int(record.state_version),
            recovery_class=recovery_class,
            reason_code=reason_code,
            next_safe_step=next_safe_step,
            automatic_retry_permitted=False,
            details={
                "connector_id": str(attempt.get("connector_id") or ""),
                "readback_plan_id": str(attempt.get("readback_plan_id") or ""),
                "source_system": str(attempt.get("source_system") or ""),
            },
        )
        return {
            "schema_version": ACTION_CLOSURE_RUNTIME_SCHEMA_VERSION,
            "owner_invoked": True,
            "owner_service": "readback_kernel",
            "canonical_transition_applied": False,
            "recovery_case_id": case["recovery_case_id"],
            "recovery_class": case["recovery_class"],
            "next_safe_step": case["next_safe_step"],
            "success_state_claimed": False,
        }


class CanonicalSettlementWatcherKernel:
    worker_id = "settlement_kernel:closure-v1"

    def __init__(
        self,
        *,
        action_store: Any,
        delayed_service: Any,
        source_readers: TrustedSourceReaderRegistry,
        recovery_cases: SQLiteRecoveryCaseStore,
        closure_evidence: SQLiteClosureEvidenceStore,
        clock: Callable[[], datetime] | None = None,
        reconciliation_gate: Any | None = None,
    ) -> None:
        self._action_store = action_store
        self._delayed_service = delayed_service
        self._source_readers = source_readers
        self._recovery_cases = recovery_cases
        self._closure_evidence = closure_evidence
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        if reconciliation_gate is not None and not callable(
            getattr(reconciliation_gate, "assert_settlement_verified_transition", None)
        ):
            raise ValueError(
                "settlement reconciliation gate must expose "
                "assert_settlement_verified_transition"
            )
        self._reconciliation_gate = reconciliation_gate

    def execute(
        self,
        *,
        work: ActionCommandWorkRequest,
        command: ActionCommandRequest,
        record: StoredActionRecord,
    ) -> dict[str, Any]:
        attempt = self._latest_attempt(command.tenant_id, command.action_id)
        if attempt is None:
            return self._recover(
                work=work,
                record=record,
                attempt={"effect_id": "unknown", "attempt_id": "unknown"},
                recovery_class="EFFECT_POSSIBLE_UNKNOWN",
                reason_code="settlement_attempt_missing",
                next_safe_step="operator_reconstruct_attempt",
            )
        try:
            decision, reader_release_id = self._source_readers.observe_with_release(
                attempt,
                action_state_version=int(record.state_version),
            )
        except LookupError:
            return self._recover(
                work=work,
                record=record,
                attempt=attempt,
                recovery_class="SOURCE_UNAVAILABLE",
                reason_code="trusted_settlement_reader_unavailable",
                next_safe_step="configure_qualified_source_reader",
            )
        except Exception as exc:
            return self._recover(
                work=work,
                record=record,
                attempt=attempt,
                recovery_class="SOURCE_CONTRADICTORY",
                reason_code=f"settlement_observation_rejected:{type(exc).__name__}",
                next_safe_step="inspect_source_reader",
            )

        observation = OutcomeObservationV2.from_readback_decision(
            attempt=attempt,
            action_state_version=int(record.state_version),
            reader_release_id=reader_release_id,
            decision=decision,
        )
        self._closure_evidence.record_observation(observation)
        if (
            self._reconciliation_gate is not None
            and _readback_decision_targets_verified(decision)
        ):
            try:
                self._reconciliation_gate.assert_settlement_verified_transition(
                    tenant_id=command.tenant_id,
                    action_id=command.action_id,
                    state_version=int(record.state_version),
                    attempt=attempt,
                )
            except Exception:
                return self._recover(
                    work=work,
                    record=record,
                    attempt=attempt,
                    recovery_class="SOURCE_CONTRADICTORY",
                    reason_code="passport_reconciliation_required",
                    next_safe_step="persist_profile_reconciliation",
                )
        now = self._clock()
        if now.tzinfo is None:
            now = now.replace(tzinfo=timezone.utc)
        now_iso = now.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
        deadline_at = work.deadline_at or (
            now + timedelta(minutes=15)
        ).isoformat().replace("+00:00", "Z")
        lease_owner_id = (
            f"{work.worker_id or self.worker_id}:"
            f"{work.process_incarnation_id or self.worker_id}:"
            f"{work.lease_epoch}"
        )
        obligation_id = stable_id(
            "settlement_obligation",
            {
                "tenant_id": command.tenant_id,
                "action_id": command.action_id,
                "effect_id": attempt["effect_id"],
                "readback_plan_id": attempt["readback_plan_id"],
            },
            n=24,
        )
        obligation = self._delayed_service.create_or_claim_settlement_obligation(
            SettlementObligationCommand(
                tenant_id=command.tenant_id,
                obligation_id=obligation_id,
                action_id=command.action_id,
                effect_id=str(attempt["effect_id"]),
                readback_plan_id=str(attempt["readback_plan_id"]),
                watch_until=deadline_at,
                expected_invariants={
                    "attempt_id": str(attempt["attempt_id"]),
                    "operation_id": str(attempt["operation_id"]),
                    "commit_token_hash": _canonical_hash(
                        {"commit_token": str(attempt["idempotency_key"])}
                    ),
                    "source_observation_id": observation.observation_id,
                },
                lease_owner_id=lease_owner_id,
                process_incarnation_id=(
                    work.process_incarnation_id or self.worker_id
                ),
                observed_at=now_iso,
                command_id=stable_id(
                    "settlement_obligation_command",
                    {"work_id": work.work_id, "action_state_version": record.state_version},
                    n=24,
                ),
            )
        )
        if not bool(getattr(obligation, "applied", False)):
            return {
                "schema_version": ACTION_CLOSURE_RUNTIME_SCHEMA_VERSION,
                "owner_invoked": True,
                "owner_service": "settlement_kernel",
                "canonical_transition_applied": False,
                "pending_reason": str(
                    getattr(obligation, "pending_reason", "")
                    or "obligation_lease_unavailable"
                ),
                "success_state_claimed": False,
            }
        settlement = self._delayed_service.apply_settlement_poll(
            SettlementPollCommand(
                tenant_id=command.tenant_id,
                action_id=command.action_id,
                expected_state_version=int(record.state_version),
                obligation_id=obligation_id,
                effect_id=str(attempt["effect_id"]),
                operation_id=str(attempt["operation_id"]),
                commit_token=str(attempt["idempotency_key"]),
                readback_plan_id=str(attempt["readback_plan_id"]),
                source_system=str(attempt["source_system"]),
                lease_owner_id=lease_owner_id,
                obligation_lease_id=str(
                    getattr(obligation, "obligation", {}).get("lease_id") or ""
                ),
                obligation_lease_epoch=int(
                    getattr(obligation, "obligation", {}).get("lease_epoch") or 0
                ),
                decision=decision,
                trusted_source_systems=(str(attempt["source_system"]),),
                command_id=stable_id(
                    "settlement_poll_command",
                    {
                        "work_id": work.work_id,
                        "observation_id": observation.observation_id,
                    },
                    n=24,
                ),
            )
        )
        canonical_state = getattr(
            getattr(settlement, "record", None),
            "state",
            record.state,
        )
        if isinstance(canonical_state, ActionState):
            canonical_state = canonical_state.value
        canonical_version = int(
            getattr(
                getattr(settlement, "record", None),
                "state_version",
                record.state_version,
            )
        )
        self._closure_evidence.record_dimensions(
            _closure_dimensions_for_decision(
                tenant_id=command.tenant_id,
                action_id=command.action_id,
                action_state_version=canonical_version,
                canonical_state=str(canonical_state),
                decision=decision,
                observation_id=observation.observation_id,
            )
        )
        if not bool(getattr(settlement, "applied", False)):
            if _parse_iso(now_iso) >= _parse_iso(deadline_at):
                updater = getattr(
                    self._action_store,
                    "update_action_obligation_status_v2",
                    None,
                )
                if callable(updater):
                    updater(
                        tenant_id=command.tenant_id,
                        obligation_id=obligation_id,
                        status="breached",
                        observation={
                            "observation_id": observation.observation_id,
                            "reason": str(getattr(settlement, "pending_reason", "") or ""),
                        },
                    )
                return self._recover(
                    work=work,
                    record=record,
                    attempt=attempt,
                    recovery_class="SETTLEMENT_LAG",
                    reason_code="settlement_deadline_breached",
                    next_safe_step="escalate_settlement_intervention",
                )
            interval = max(1, int(work.payload.get("poll_interval_seconds") or 30))
            next_due = (now + timedelta(seconds=interval)).isoformat().replace(
                "+00:00",
                "Z",
            )
            return {
                "schema_version": ACTION_CLOSURE_RUNTIME_SCHEMA_VERSION,
                "owner_invoked": True,
                "owner_service": "settlement_kernel",
                "canonical_transition_applied": False,
                "canonical_state": str(canonical_state),
                "canonical_state_version": canonical_version,
                "pending_reason": str(
                    getattr(settlement, "pending_reason", "")
                    or "settlement_observation_unresolved"
                ),
                "reschedule_required": True,
                "next_due_at": next_due,
                "success_state_claimed": False,
            }
        return {
            "schema_version": ACTION_CLOSURE_RUNTIME_SCHEMA_VERSION,
            "owner_invoked": True,
            "owner_service": "settlement_kernel",
            "canonical_transition_applied": True,
            "canonical_state": str(canonical_state),
            "canonical_state_version": canonical_version,
            "receipt_id": str(getattr(settlement, "receipt_id", "") or ""),
            "source_observation_id": observation.observation_id,
            "success_state_claimed": False,
        }

    def _latest_attempt(self, tenant_id: str, action_id: str) -> dict[str, Any] | None:
        getter = getattr(self._action_store, "latest_connector_attempt_for_action_v2", None)
        if not callable(getter):
            raise ValueError("closure action store must expose latest connector attempt")
        attempt = getter(tenant_id, action_id)
        return dict(attempt) if attempt is not None else None

    def _recover(
        self,
        *,
        work: ActionCommandWorkRequest,
        record: StoredActionRecord,
        attempt: Mapping[str, Any],
        recovery_class: str,
        reason_code: str,
        next_safe_step: str,
    ) -> dict[str, Any]:
        case = self._recovery_cases.open(
            tenant_id=work.tenant_id,
            action_id=work.action_id,
            effect_id=str(attempt.get("effect_id") or "unknown"),
            attempt_id=str(attempt.get("attempt_id") or "unknown"),
            state_version=int(record.state_version),
            recovery_class=recovery_class,
            reason_code=reason_code,
            next_safe_step=next_safe_step,
            automatic_retry_permitted=False,
        )
        return {
            "schema_version": ACTION_CLOSURE_RUNTIME_SCHEMA_VERSION,
            "owner_invoked": True,
            "owner_service": "settlement_kernel",
            "canonical_transition_applied": False,
            "recovery_case_id": case["recovery_case_id"],
            "recovery_class": case["recovery_class"],
            "success_state_claimed": False,
        }


class CanonicalCompensationStartKernel:
    worker_id = "compensation_kernel:closure-v1"

    def __init__(
        self,
        *,
        action_store: Any,
        delayed_service: Any,
        programs: CompensationProgramRegistry,
        recovery_cases: SQLiteRecoveryCaseStore,
        proposal_intake_service: Any | None = None,
        source_readers: TrustedSourceReaderRegistry | None = None,
        closure_evidence: SQLiteClosureEvidenceStore | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._action_store = action_store
        self._delayed_service = delayed_service
        self._programs = programs
        self._recovery_cases = recovery_cases
        self._proposal_intake_service = proposal_intake_service
        self._source_readers = source_readers
        self._closure_evidence = closure_evidence
        self._clock = clock or (lambda: datetime.now(timezone.utc))

    def execute(
        self,
        *,
        work: ActionCommandWorkRequest,
        command: ActionCommandRequest,
        record: StoredActionRecord,
    ) -> dict[str, Any]:
        getter = getattr(self._action_store, "latest_connector_attempt_for_action_v2", None)
        if not callable(getter):
            raise ValueError("closure action store must expose latest connector attempt")
        attempt = getter(command.tenant_id, command.action_id)
        attempt = dict(attempt) if attempt is not None else {}
        parent_action_type = str(getattr(getattr(record, "identity", None), "action_type", "") or "")
        program = self._programs.resolve(str(attempt.get("connector_id") or ""), parent_action_type)
        if program is None:
            case = self._recovery_cases.open(
                tenant_id=command.tenant_id,
                action_id=command.action_id,
                effect_id=str(attempt.get("effect_id") or "unknown"),
                attempt_id=str(attempt.get("attempt_id") or "unknown"),
                state_version=int(record.state_version),
                recovery_class="COMPENSATION_UNAVAILABLE",
                reason_code="qualified_compensation_program_unavailable",
                next_safe_step="operator_define_or_select_mitigation",
                automatic_retry_permitted=False,
            )
            return {
                "schema_version": ACTION_CLOSURE_RUNTIME_SCHEMA_VERSION,
                "owner_invoked": True,
                "owner_service": "compensation_kernel",
                "child_action_created": False,
                "recovery_case_id": case["recovery_case_id"],
                "recovery_class": case["recovery_class"],
                "success_state_claimed": False,
            }
        submit_canonical_child = (
            self._proposal_intake_service is not None
            and bool(program.target_claim)
            and bool(program.parameters_claim)
        )
        if (
            self._proposal_intake_service is not None
            and program.capability_mode != "manual"
            and (not program.target_claim or not program.parameters_claim)
        ):
            case = self._recovery_cases.open(
                tenant_id=command.tenant_id,
                action_id=command.action_id,
                effect_id=str(attempt.get("effect_id") or "unknown"),
                attempt_id=str(attempt.get("attempt_id") or "unknown"),
                state_version=int(record.state_version),
                recovery_class="COMPENSATION_UNAVAILABLE",
                reason_code="compensation_program_missing_canonical_candidate",
                next_safe_step="publish_candidate_bound_compensation_program",
                automatic_retry_permitted=False,
            )
            return {
                "schema_version": ACTION_CLOSURE_RUNTIME_SCHEMA_VERSION,
                "owner_invoked": True,
                "owner_service": "compensation_kernel",
                "child_action_created": False,
                "recovery_case_id": case["recovery_case_id"],
                "recovery_class": case["recovery_class"],
                "success_state_claimed": False,
            }
        compensation_key = stable_id(
            "compensation_claim",
            {
                "tenant_id": command.tenant_id,
                "parent_action_id": command.action_id,
                "parent_effect_id": attempt["effect_id"],
                "program_id": program.program_id,
            },
            n=24,
        )
        try:
            claim_result = self._delayed_service.claim_compensation(
                CompensationClaimCommand(
                    tenant_id=command.tenant_id,
                    parent_action_id=command.action_id,
                    expected_parent_state_version=int(record.state_version),
                    parent_effect_id=str(attempt["effect_id"]),
                    compensation_key=compensation_key,
                    claim_owner_id=self.worker_id,
                    process_incarnation_id=(
                        work.process_incarnation_id or self.worker_id
                    ),
                    capability_mode=program.capability_mode,
                    observed_at=self._now_iso(),
                    command_id=stable_id(
                        "compensation_claim_command",
                        {"work_id": work.work_id},
                        n=24,
                    ),
                )
            )
        except ValueError as exc:
            if "active compensation lease" not in str(exc):
                raise
            return self._reschedule_result(
                work=work,
                reason_code="active_compensation_lease",
            )
        claim = dict(getattr(claim_result, "compensation_claim", {}) or {})
        compensation_lease_id = str(claim.get("lease_id") or "")
        compensation_lease_epoch = int(claim.get("lease_epoch") or 0)
        existing_child_action_id = str(claim.get("child_action_id") or "")
        if existing_child_action_id:
            return self._watch_existing_child(
                work=work,
                command=command,
                record=record,
                attempt=attempt,
                program=program,
                compensation_key=compensation_key,
                claim=claim,
                child_action_id=existing_child_action_id,
            )
        if submit_canonical_child:
            candidate = UntrustedActionProposalCandidateV1.from_mapping(
                {
                    "provider_id": "yuvin.compensation_planner",
                    "provider_model_id": "deterministic.compensation_program.v2",
                    "provider_request_id": work.work_id,
                    "provider_proposal_id": stable_id(
                        "compensation_child_proposal",
                        {
                            "tenant_id": command.tenant_id,
                            "parent_action_id": command.action_id,
                            "parent_effect_id": attempt["effect_id"],
                            "program_id": program.program_id,
                        },
                        n=24,
                    ),
                    "idempotency_key": compensation_key,
                    "connector_id": program.child_connector_id,
                    "action_type": program.child_action_type,
                    "target_claim": dict(program.target_claim),
                    "parameters_claim": dict(program.parameters_claim),
                    "claimed_evidence_handles": list(program.evidence_handles),
                    "expected_external_mutation": True,
                    "proposal_created_at": _now_iso(),
                    "framework_id": "yuvin.closure_runtime",
                    "parent_process_id": command.action_id,
                    "declared_rationale_hash": _canonical_hash(
                        {
                            "program_id": program.program_id,
                            "parent_action_id": command.action_id,
                        }
                    ),
                }
            )
            intake_result = self._proposal_intake_service.submit(
                candidate,
                principal=TrustedActionPrincipal(
                    tenant_id=command.tenant_id,
                    principal_id="kernel:compensation_planner",
                    roles=("proposal_submitter",),
                    trust_source="yuvin_compensation_program",
                ),
                evidence_handles=program.evidence_handles,
            )
            child_action_id = str(intake_result.canonical_action_id)
            child_result = (
                self._delayed_service.link_existing_compensation_child_action(
                    ExistingCompensationChildLinkCommand(
                        tenant_id=command.tenant_id,
                        parent_action_id=command.action_id,
                        parent_effect_id=str(attempt["effect_id"]),
                        compensation_key=compensation_key,
                        child_action_id=child_action_id,
                        compensation_lease_id=compensation_lease_id,
                        compensation_lease_epoch=compensation_lease_epoch,
                        command_id=stable_id(
                            "compensation_child_link_command",
                            {
                                "work_id": work.work_id,
                                "child_action_id": child_action_id,
                            },
                            n=24,
                        ),
                    )
                )
            )
            child_record = getattr(child_result, "record", None)
            child_state = str(intake_result.canonical_state)
            child_state_version = int(intake_result.state_version)
            child_receipt_id = str(intake_result.intake_receipt_id)
        else:
            child_action_id = stable_id(
                "compensation_child_action",
                {
                    "tenant_id": command.tenant_id,
                    "parent_action_id": command.action_id,
                    "parent_effect_id": attempt["effect_id"],
                    "program_id": program.program_id,
                },
                n=24,
            )
            child_result = self._delayed_service.create_compensation_child_action(
                CompensationChildActionCommand(
                    tenant_id=command.tenant_id,
                    parent_action_id=command.action_id,
                    parent_effect_id=str(attempt["effect_id"]),
                    compensation_key=compensation_key,
                    child_action_id=child_action_id,
                    action_type=program.child_action_type,
                    requested_by_principal_id="kernel:compensation_kernel",
                    scope_id=program.scope_id,
                    target_hash=program.target_hash,
                    parameters_hash=program.parameters_hash,
                    intent_fingerprint=program.intent_fingerprint,
                    compensation_lease_id=compensation_lease_id,
                    compensation_lease_epoch=compensation_lease_epoch,
                    command_id=stable_id(
                        "compensation_child_command",
                        {"work_id": work.work_id},
                        n=24,
                    ),
                )
            )
            child_record = getattr(child_result, "record", None)
            child_state = getattr(child_record, "state", ActionState.PROPOSED)
            child_state_version = int(getattr(child_record, "state_version", 1))
            child_receipt_id = str(getattr(child_result, "receipt_id", "") or "")
        if isinstance(child_state, ActionState):
            child_state = child_state.value
        result = {
            "schema_version": ACTION_CLOSURE_RUNTIME_SCHEMA_VERSION,
            "owner_invoked": True,
            "owner_service": "compensation_kernel",
            "compensation_program_id": program.program_id,
            "compensation_key": compensation_key,
            "child_action_id": child_action_id,
            "child_action_created": bool(getattr(child_result, "applied", False)),
            "child_canonical_state": str(child_state),
            "child_canonical_state_version": child_state_version,
            "child_receipt_id": child_receipt_id,
            "next_step": "route_child_through_canonical_governance",
            "success_state_claimed": False,
        }
        if self._proposal_intake_service is not None:
            result.update(
                {
                    "reschedule_required": True,
                    "next_due_at": self._next_due_at(work),
                    "pending_reason": "compensation_child_not_verified",
                }
            )
        return result

    def _watch_existing_child(
        self,
        *,
        work: ActionCommandWorkRequest,
        command: ActionCommandRequest,
        record: StoredActionRecord,
        attempt: Mapping[str, Any],
        program: CompensationProgramV2,
        compensation_key: str,
        claim: Mapping[str, Any],
        child_action_id: str,
    ) -> dict[str, Any]:
        getter = getattr(self._action_store, "get_action_v2", None)
        if not callable(getter):
            raise ValueError("closure action store must expose get_action_v2")
        child = getter(command.tenant_id, child_action_id)
        if child is None:
            return self._recover_program(
                work=work,
                record=record,
                attempt=attempt,
                reason_code="compensation_claim_child_missing",
                next_safe_step="reconstruct_compensation_child",
            )
        if child.state == ActionState.VERIFIED:
            if self._source_readers is None or self._closure_evidence is None:
                return self._recover_program(
                    work=work,
                    record=record,
                    attempt=attempt,
                    reason_code="parent_remediation_source_reader_unavailable",
                    next_safe_step="configure_parent_remediation_reader",
                )
            try:
                decision, reader_release_id = (
                    self._source_readers.observe_with_release(
                        dict(attempt),
                        action_state_version=int(record.state_version),
                    )
                )
            except Exception as exc:
                return self._recover_program(
                    work=work,
                    record=record,
                    attempt=attempt,
                    reason_code=f"parent_remediation_read_rejected:{type(exc).__name__}",
                    next_safe_step="inspect_parent_remediation_source",
                )
            observation = OutcomeObservationV2.from_readback_decision(
                attempt=attempt,
                action_state_version=int(record.state_version),
                reader_release_id=reader_release_id,
                decision=decision,
            )
            self._closure_evidence.record_observation(observation)
            resolved = self._delayed_service.complete_parent_compensation(
                CompensationResolutionCommand(
                    tenant_id=command.tenant_id,
                    parent_action_id=command.action_id,
                    expected_parent_state_version=int(record.state_version),
                    parent_effect_id=str(attempt["effect_id"]),
                    compensation_key=compensation_key,
                    child_action_id=child_action_id,
                    operation_id=str(attempt["operation_id"]),
                    commit_token=str(attempt["idempotency_key"]),
                    readback_plan_id=str(attempt["readback_plan_id"]),
                    source_system=str(attempt["source_system"]),
                    remediation_readback=decision,
                    command_id=stable_id(
                        "compensation_parent_resolution_command",
                        {
                            "work_id": work.work_id,
                            "child_action_id": child_action_id,
                            "observation_id": observation.observation_id,
                        },
                        n=24,
                    ),
                )
            )
            parent_state = getattr(
                getattr(resolved, "record", None),
                "state",
                record.state,
            )
            if isinstance(parent_state, ActionState):
                parent_state = parent_state.value
            parent_version = int(
                getattr(
                    getattr(resolved, "record", None),
                    "state_version",
                    record.state_version,
                )
            )
            self._closure_evidence.record_dimensions(
                ClosureDimensionSnapshotV1(
                    tenant_id=command.tenant_id,
                    action_id=command.action_id,
                    action_state_version=parent_version,
                    dispatch="response_observed",
                    reality="confirmed",
                    remedy="verified",
                    obligation="closed_with_residual",
                    uncertainty_class="EFFECT_CONFIRMED",
                    source_observation_id=observation.observation_id,
                )
            )
            return {
                "schema_version": ACTION_CLOSURE_RUNTIME_SCHEMA_VERSION,
                "owner_invoked": True,
                "owner_service": "compensation_kernel",
                "canonical_transition_applied": bool(
                    getattr(resolved, "applied", False)
                ),
                "canonical_state": str(parent_state),
                "canonical_state_version": parent_version,
                "child_action_id": child_action_id,
                "child_canonical_state": child.state.value,
                "receipt_id": str(getattr(resolved, "receipt_id", "") or ""),
                "source_observation_id": observation.observation_id,
                "success_state_claimed": False,
            }
        terminal_failure_states = {
            ActionState.REJECTED,
            ActionState.DENIED,
            ActionState.EXPIRED,
            ActionState.DUPLICATE_BLOCKED,
            ActionState.EXECUTION_FAILED,
            ActionState.COMPENSATION_FAILED,
            ActionState.CANCELLED,
            ActionState.REVOKED,
        }
        if child.state in terminal_failure_states:
            failed = self._delayed_service.fail_parent_compensation(
                CompensationFailureCommand(
                    tenant_id=command.tenant_id,
                    parent_action_id=command.action_id,
                    expected_parent_state_version=int(record.state_version),
                    parent_effect_id=str(attempt["effect_id"]),
                    compensation_key=compensation_key,
                    child_action_id=child_action_id,
                    reason_code="compensation_child_terminal_failure",
                    failure_evidence={
                        "child_state": child.state.value,
                        "child_state_version": child.state_version,
                        "program_id": program.program_id,
                    },
                    command_id=stable_id(
                        "compensation_parent_failure_command",
                        {
                            "work_id": work.work_id,
                            "child_action_id": child_action_id,
                            "child_state": child.state.value,
                            "child_state_version": child.state_version,
                        },
                        n=24,
                    ),
                )
            )
            return {
                "schema_version": ACTION_CLOSURE_RUNTIME_SCHEMA_VERSION,
                "owner_invoked": True,
                "owner_service": "compensation_kernel",
                "canonical_transition_applied": bool(getattr(failed, "applied", False)),
                "canonical_state": ActionState.COMPENSATION_FAILED.value,
                "child_action_id": child_action_id,
                "child_canonical_state": child.state.value,
                "receipt_id": str(getattr(failed, "receipt_id", "") or ""),
                "success_state_claimed": False,
            }
        if work.deadline_at and _parse_iso(self._now_iso()) >= _parse_iso(
            work.deadline_at
        ):
            return self._recover_program(
                work=work,
                record=record,
                attempt=attempt,
                reason_code="compensation_child_deadline_breached",
                next_safe_step="escalate_compensation_intervention",
            )
        return {
            **self._reschedule_result(
                work=work,
                reason_code="compensation_child_not_verified",
            ),
            "child_action_id": child_action_id,
            "child_canonical_state": child.state.value,
            "child_canonical_state_version": child.state_version,
        }

    def _recover_program(
        self,
        *,
        work: ActionCommandWorkRequest,
        record: StoredActionRecord,
        attempt: Mapping[str, Any],
        reason_code: str,
        next_safe_step: str,
    ) -> dict[str, Any]:
        case = self._recovery_cases.open(
            tenant_id=work.tenant_id,
            action_id=work.action_id,
            effect_id=str(attempt.get("effect_id") or "unknown"),
            attempt_id=str(attempt.get("attempt_id") or "unknown"),
            state_version=int(record.state_version),
            recovery_class="COMPENSATION_UNAVAILABLE",
            reason_code=reason_code,
            next_safe_step=next_safe_step,
            automatic_retry_permitted=False,
        )
        return {
            "schema_version": ACTION_CLOSURE_RUNTIME_SCHEMA_VERSION,
            "owner_invoked": True,
            "owner_service": "compensation_kernel",
            "canonical_transition_applied": False,
            "recovery_case_id": case["recovery_case_id"],
            "recovery_class": case["recovery_class"],
            "success_state_claimed": False,
        }

    def _reschedule_result(
        self,
        *,
        work: ActionCommandWorkRequest,
        reason_code: str,
    ) -> dict[str, Any]:
        return {
            "schema_version": ACTION_CLOSURE_RUNTIME_SCHEMA_VERSION,
            "owner_invoked": True,
            "owner_service": "compensation_kernel",
            "canonical_transition_applied": False,
            "pending_reason": reason_code,
            "reschedule_required": True,
            "next_due_at": self._next_due_at(work),
            "success_state_claimed": False,
        }

    def _next_due_at(self, work: ActionCommandWorkRequest) -> str:
        interval = max(1, int(work.payload.get("poll_interval_seconds") or 30))
        now = self._clock()
        if now.tzinfo is None:
            now = now.replace(tzinfo=timezone.utc)
        return (now + timedelta(seconds=interval)).isoformat().replace(
            "+00:00",
            "Z",
        )

    def _now_iso(self) -> str:
        now = self._clock()
        if now.tzinfo is None:
            now = now.replace(tzinfo=timezone.utc)
        return now.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


class CanonicalLocalClosureWorkerRuntime:
    """Database-timed single-node scheduler for all nonterminal closure work."""

    _WORK_BY_STATE = {
        ActionState.READBACK_PENDING: (
            "readback_retry",
            "readback_kernel",
            ActionCommandKind.RETRY_READBACK,
        ),
        ActionState.SETTLEMENT_PENDING: (
            "settlement_poll",
            "settlement_kernel",
            ActionCommandKind.RETRY_READBACK,
        ),
        ActionState.COMPENSATION_REQUIRED: (
            "compensation_start",
            "compensation_kernel",
            ActionCommandKind.START_COMPENSATION,
        ),
    }

    def __init__(
        self,
        *,
        action_store: Any,
        work_queue: SQLiteActionCommandWorkQueue,
        readback_kernel: Any,
        settlement_kernel: Any,
        compensation_kernel: Any,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._action_store = action_store
        self._work_queue = work_queue
        self._kernels = {
            "readback_kernel": readback_kernel,
            "settlement_kernel": settlement_kernel,
            "compensation_kernel": compensation_kernel,
        }
        self._clock = clock or (lambda: datetime.now(timezone.utc))

    def schedule_action(
        self,
        *,
        tenant_id: str,
        action_id: str,
        not_before: str = "",
        deadline_at: str = "",
        poll_interval_seconds: int = 30,
    ) -> ActionCommandWorkRequest | None:
        record = self._get_action(tenant_id, action_id)
        work_shape = self._WORK_BY_STATE.get(record.state)
        if work_shape is None:
            return None
        now = self._clock()
        if now.tzinfo is None:
            now = now.replace(tzinfo=timezone.utc)
        now_iso = now.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
        due = str(not_before or "").strip() or now_iso
        deadline = str(deadline_at or "").strip() or (
            now + timedelta(minutes=15)
        ).isoformat().replace("+00:00", "Z")
        work_type, owner_service, command_kind = work_shape
        command_id = stable_id(
            "closure_scheduled_command",
            {
                "tenant_id": record.identity.tenant_id,
                "action_id": record.identity.action_id,
                "state": record.state.value,
                "state_version": record.state_version,
                "work_type": work_type,
            },
            n=24,
        )
        return self._work_queue.enqueue(
            ActionCommandWorkRequest(
                tenant_id=record.identity.tenant_id,
                action_id=record.identity.action_id,
                command_id=command_id,
                work_type=work_type,
                owner_service=owner_service,
                state_version=record.state_version,
                actor_principal_id="kernel:closure_scheduler",
                payload={
                    "source_state": record.state.value,
                    "expected_state_version": record.state_version,
                    "command_kind": command_kind.value,
                    "poll_interval_seconds": max(1, int(poll_interval_seconds)),
                },
                not_before=due,
                deadline_at=deadline,
            )
        )

    def run_once(
        self,
        *,
        owner_service: str,
        worker_id: str,
        process_incarnation_id: str,
        lease_ttl_seconds: int = 60,
        now: str = "",
    ) -> ActionCommandWorkRequest | None:
        normalized_owner = str(owner_service or "").strip()
        kernel = self._kernels.get(normalized_owner)
        if kernel is None:
            raise ValueError("unknown closure owner service")
        claimed = self._work_queue.claim_next_due(
            owner_service=normalized_owner,
            worker_id=worker_id,
            process_incarnation_id=process_incarnation_id,
            lease_ttl_seconds=lease_ttl_seconds,
            now=now,
        )
        if claimed is None:
            return None
        record = self._get_action(claimed.tenant_id, claimed.action_id)
        expected_state = ActionState(str(claimed.payload["source_state"]))
        if (
            record.state != expected_state
            or record.state_version != claimed.state_version
        ):
            return self._work_queue.complete(
                claimed.work_id,
                owner_result={
                    "schema_version": ACTION_CLOSURE_RUNTIME_SCHEMA_VERSION,
                    "owner_invoked": False,
                    "owner_service": normalized_owner,
                    "stale_work_discarded": True,
                    "expected_state": expected_state.value,
                    "expected_state_version": claimed.state_version,
                    "observed_state": record.state.value,
                    "observed_state_version": record.state_version,
                    "success_state_claimed": False,
                },
                expected_lease_id=claimed.lease_id,
                expected_lease_epoch=claimed.lease_epoch,
            )
        command = ActionCommandRequest(
            action_id=claimed.action_id,
            command=ActionCommandKind(str(claimed.payload["command_kind"])),
            expected_state=expected_state,
            expected_state_version=claimed.state_version,
            command_id=claimed.command_id,
            actor=TrustedActionPrincipal(
                tenant_id=claimed.tenant_id,
                principal_id="kernel:closure_scheduler",
                roles=("operator",),
                trust_source="yuvin_closure_runtime",
            ),
        )
        try:
            result = kernel.execute(
                work=claimed,
                command=command,
                record=record,
            )
        except Exception as exc:
            self._work_queue.fail(
                claimed.work_id,
                owner_result={
                    "schema_version": ACTION_CLOSURE_RUNTIME_SCHEMA_VERSION,
                    "owner_invoked": False,
                    "owner_service": normalized_owner,
                    "error_type": type(exc).__name__,
                    "success_state_claimed": False,
                },
                expected_lease_id=claimed.lease_id,
                expected_lease_epoch=claimed.lease_epoch,
            )
            raise
        if bool(result.get("reschedule_required")):
            return self._work_queue.reschedule(
                claimed.work_id,
                next_due_at=str(result.get("next_due_at") or ""),
                owner_result=result,
                expected_lease_id=claimed.lease_id,
                expected_lease_epoch=claimed.lease_epoch,
            )
        completed = self._work_queue.complete(
            claimed.work_id,
            owner_result=result,
            owner_receipt_id=str(result.get("receipt_id") or ""),
            expected_lease_id=claimed.lease_id,
            expected_lease_epoch=claimed.lease_epoch,
        )
        fresh = self._get_action(claimed.tenant_id, claimed.action_id)
        if (
            fresh.state_version != record.state_version
            and fresh.state in self._WORK_BY_STATE
        ):
            self.schedule_action(
                tenant_id=fresh.identity.tenant_id,
                action_id=fresh.identity.action_id,
                not_before=str(result.get("next_due_at") or ""),
                deadline_at=claimed.deadline_at,
                poll_interval_seconds=int(
                    claimed.payload.get("poll_interval_seconds") or 30
                ),
            )
        return completed

    def _get_action(self, tenant_id: str, action_id: str) -> StoredActionRecord:
        getter = getattr(self._action_store, "get_action_v2", None)
        if not callable(getter):
            raise ValueError("closure action store must expose get_action_v2")
        record = getter(
            str(tenant_id or "").strip(),
            str(action_id or "").strip(),
        )
        if record is None:
            raise ValueError(f"unknown action_id: {action_id}")
        return record


def _closure_dimensions_for_decision(
    *,
    tenant_id: str,
    action_id: str,
    action_state_version: int,
    canonical_state: str,
    decision: ReadbackDecision,
    observation_id: str,
    reconciliation_verified: bool = False,
) -> ClosureDimensionSnapshotV1:
    state = str(canonical_state or "").strip().upper()
    verification = str(decision.verification_status or "").strip().lower()
    consistency = str(decision.consistency_status or "").strip().lower()
    if state == ActionState.VERIFIED.value:
        reality = "confirmed"
        remedy = "verified" if reconciliation_verified else "none"
        obligation = "closed"
        uncertainty = "EFFECT_CONFIRMED"
    elif state == ActionState.COMPENSATION_REQUIRED.value:
        reality = "diverged"
        remedy = "proposed"
        obligation = "open"
        uncertainty = "DIVERGED_FROM_INTENT"
    elif "contradict" in consistency or consistency in {
        "witness_conflict",
        "conflicting",
    }:
        reality = "conflicting"
        remedy = "none"
        obligation = "open"
        uncertainty = "SOURCE_CONTRADICTORY"
    elif state == ActionState.SETTLEMENT_PENDING.value or (
        verification == "pending_settlement"
    ):
        reality = "lagging"
        remedy = "none"
        obligation = "open"
        uncertainty = "SETTLEMENT_LAG"
    elif consistency == "diverged":
        reality = "diverged"
        remedy = "proposed" if decision.needs_compensation else "none"
        obligation = "open"
        uncertainty = "DIVERGED_FROM_INTENT"
    elif decision.observed:
        reality = "consistent" if consistency == "consistent" else "unobserved"
        remedy = "none"
        obligation = "open"
        uncertainty = "EFFECT_CONFIRMED" if consistency == "consistent" else "EFFECT_POSSIBLE_UNKNOWN"
    else:
        reality = "unobserved"
        remedy = "none"
        obligation = "open"
        uncertainty = "EFFECT_POSSIBLE_UNKNOWN"
    return ClosureDimensionSnapshotV1(
        tenant_id=tenant_id,
        action_id=action_id,
        action_state_version=action_state_version,
        dispatch="response_observed",
        reality=reality,
        remedy=remedy,
        obligation=obligation,
        uncertainty_class=uncertainty,
        source_observation_id=observation_id,
    )


__all__ = [
    "ACTION_CLOSURE_RUNTIME_SCHEMA_VERSION",
    "CanonicalCompensationStartKernel",
    "CanonicalLocalClosureWorkerRuntime",
    "CanonicalReadbackRetryKernel",
    "CanonicalSettlementWatcherKernel",
    "ClosureDimensionSnapshotV1",
    "CompensationProgramRegistry",
    "CompensationProgramV2",
    "OutcomeObservationV2",
    "SQLiteClosureEvidenceStore",
    "SQLiteRecoveryCaseStore",
    "SourceObservationRequestV2",
    "TrustedSourceReaderRegistry",
]
