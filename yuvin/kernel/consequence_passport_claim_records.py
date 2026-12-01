"""Durable, typed assurance facts used by Consequence Passport v2.

This isolated module deliberately does not own action transitions, connector
execution, or passport signing.  It records only narrow, hash-bound facts that
a later canonical snapshot reader can load.  No class accepts free-form
customer text, provider payloads, credentials, or raw capability tokens.
"""
from __future__ import annotations

import json
import re
import sqlite3
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterator, Mapping

from yuvin.kernel.consequence_passport_contracts_v2 import (
    sha256_consequence_passport_value_v2,
    canonical_consequence_passport_json_v2,
)


ACTION_PROPOSAL_GUARD_DECISION_V1_SCHEMA_VERSION = (
    "yuvin.action_proposal_guard_decision.v1"
)
CONSEQUENCE_RECONCILIATION_SOURCE_OBSERVATION_V1_SCHEMA_VERSION = (
    "yuvin.consequence_reconciliation_source_observation.v1"
)
CONSEQUENCE_RECONCILIATION_DECISION_V2_SCHEMA_VERSION = (
    "yuvin.consequence_reconciliation_decision.v2"
)
CONSEQUENCE_PASSPORT_CLAIM_RECORD_STORE_SCHEMA_VERSION = (
    "yuvin.consequence_passport_claim_record_store.v1"
)

_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_IDENTIFIER_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._:@/-]{0,255}$")


def _identifier(value: Any, name: str) -> str:
    text = str(value or "").strip()
    if not _IDENTIFIER_RE.fullmatch(text):
        raise ValueError(f"consequence_passport_claim.{name}_invalid")
    return text


def _sha256(value: Any, name: str) -> str:
    digest = str(value or "").strip()
    if not _SHA256_RE.fullmatch(digest):
        raise ValueError(f"consequence_passport_claim.{name}_invalid")
    return digest


def _state_version(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError("consequence_passport_claim.state_version_invalid")
    return value


def _identifiers(value: Any, name: str) -> tuple[str, ...]:
    if not isinstance(value, (tuple, list)):
        raise ValueError(f"consequence_passport_claim.{name}_list_required")
    values = tuple(_identifier(item, f"{name}.item") for item in value)
    if not values:
        raise ValueError(f"consequence_passport_claim.{name}_required")
    if len(values) != len(set(values)):
        raise ValueError(f"consequence_passport_claim.{name}_duplicate")
    return tuple(sorted(values))


def _exact_reconciliation_binding(value: Any) -> tuple[Any, ...]:
    return (
        value.tenant_id,
        value.action_id,
        value.state_version,
        value.assurance_profile_hash,
        value.attempt_id,
        value.effect_reservation_hash,
        value.operation_token_hash,
        value.commit_token_hash,
        value.readback_plan_id,
    )


@dataclass(frozen=True)
class ActionProposalGuardDecisionV1:
    """A structured guard outcome bound to one exact proposed action version."""

    tenant_id: str
    action_id: str
    state_version: int
    assurance_profile_hash: str
    proposal_snapshot_hash: str
    guard_decision_id: str
    guard_policy_hash: str
    grant_hash: str
    agent_principal_hash: str
    allowed_tools_hash: str
    revocation_watermark: str
    authorized: bool
    reason_codes: tuple[str, ...]
    decision_hash: str = ""
    schema_version: str = ACTION_PROPOSAL_GUARD_DECISION_V1_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.schema_version != ACTION_PROPOSAL_GUARD_DECISION_V1_SCHEMA_VERSION:
            raise ValueError("consequence_passport_claim.guard_decision_schema_version_invalid")
        for name in (
            "tenant_id",
            "action_id",
            "guard_decision_id",
            "revocation_watermark",
        ):
            object.__setattr__(self, name, _identifier(getattr(self, name), name))
        object.__setattr__(self, "state_version", _state_version(self.state_version))
        for name in (
            "assurance_profile_hash",
            "proposal_snapshot_hash",
            "guard_policy_hash",
            "grant_hash",
            "agent_principal_hash",
            "allowed_tools_hash",
        ):
            object.__setattr__(self, name, _sha256(getattr(self, name), name))
        if not isinstance(self.authorized, bool):
            raise ValueError("consequence_passport_claim.guard_authorized_boolean_required")
        object.__setattr__(self, "reason_codes", _identifiers(self.reason_codes, "reason_codes"))
        expected = sha256_consequence_passport_value_v2(self._hash_material())
        supplied = str(self.decision_hash or "").strip()
        if supplied and supplied != expected:
            raise ValueError("consequence_passport_claim.guard_decision_hash_mismatch")
        object.__setattr__(self, "decision_hash", expected)

    def _hash_material(self) -> dict[str, Any]:
        return {key: value for key, value in asdict(self).items() if key != "decision_hash"}

    @classmethod
    def issue(cls, **payload: Any) -> "ActionProposalGuardDecisionV1":
        return cls(
            **{
                **payload,
                "reason_codes": tuple(payload.get("reason_codes") or ()),
                "decision_hash": "",
                "schema_version": ACTION_PROPOSAL_GUARD_DECISION_V1_SCHEMA_VERSION,
            }
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ConsequenceReconciliationSourceObservationV1:
    """One independent source observation bound to one dispatch/readback tuple."""

    tenant_id: str
    action_id: str
    state_version: int
    assurance_profile_hash: str
    attempt_id: str
    effect_reservation_hash: str
    operation_token_hash: str
    commit_token_hash: str
    readback_plan_id: str
    source_id: str
    external_receipt_hash: str
    readback_payload_hash: str
    verified: bool
    observation_hash: str = ""
    schema_version: str = CONSEQUENCE_RECONCILIATION_SOURCE_OBSERVATION_V1_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.schema_version != CONSEQUENCE_RECONCILIATION_SOURCE_OBSERVATION_V1_SCHEMA_VERSION:
            raise ValueError("consequence_passport_claim.source_observation_schema_version_invalid")
        for name in ("tenant_id", "action_id", "attempt_id", "readback_plan_id", "source_id"):
            object.__setattr__(self, name, _identifier(getattr(self, name), name))
        object.__setattr__(self, "state_version", _state_version(self.state_version))
        for name in (
            "assurance_profile_hash",
            "effect_reservation_hash",
            "operation_token_hash",
            "commit_token_hash",
            "external_receipt_hash",
            "readback_payload_hash",
        ):
            object.__setattr__(self, name, _sha256(getattr(self, name), name))
        if not isinstance(self.verified, bool):
            raise ValueError("consequence_passport_claim.source_observation_verified_boolean_required")
        expected = sha256_consequence_passport_value_v2(self._hash_material())
        supplied = str(self.observation_hash or "").strip()
        if supplied and supplied != expected:
            raise ValueError("consequence_passport_claim.observation_hash_mismatch")
        object.__setattr__(self, "observation_hash", expected)

    def _hash_material(self) -> dict[str, Any]:
        return {key: value for key, value in asdict(self).items() if key != "observation_hash"}

    @classmethod
    def issue(cls, **payload: Any) -> "ConsequenceReconciliationSourceObservationV1":
        return cls(
            **{
                **payload,
                "observation_hash": "",
                "schema_version": CONSEQUENCE_RECONCILIATION_SOURCE_OBSERVATION_V1_SCHEMA_VERSION,
            }
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ConsequenceReconciliationDecisionV2:
    """A complete conjunctive reconciliation result for one executed attempt.

    ``verified`` is not a claim supplied by a caller: it must be exactly the
    conjunction of every required source observation's verified result.
    """

    tenant_id: str
    action_id: str
    state_version: int
    assurance_profile_hash: str
    attempt_id: str
    effect_reservation_hash: str
    operation_token_hash: str
    commit_token_hash: str
    readback_plan_id: str
    reconciliation_decision_id: str
    required_source_ids: tuple[str, ...]
    source_observations: tuple[ConsequenceReconciliationSourceObservationV1, ...]
    verified: bool
    decision_hash: str = ""
    schema_version: str = CONSEQUENCE_RECONCILIATION_DECISION_V2_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.schema_version != CONSEQUENCE_RECONCILIATION_DECISION_V2_SCHEMA_VERSION:
            raise ValueError("consequence_passport_claim.reconciliation_decision_schema_version_invalid")
        for name in (
            "tenant_id",
            "action_id",
            "attempt_id",
            "readback_plan_id",
            "reconciliation_decision_id",
        ):
            object.__setattr__(self, name, _identifier(getattr(self, name), name))
        object.__setattr__(self, "state_version", _state_version(self.state_version))
        for name in (
            "assurance_profile_hash",
            "effect_reservation_hash",
            "operation_token_hash",
            "commit_token_hash",
        ):
            object.__setattr__(self, name, _sha256(getattr(self, name), name))
        required = _identifiers(self.required_source_ids, "required_source_ids")
        object.__setattr__(self, "required_source_ids", required)
        if not isinstance(self.source_observations, (tuple, list)):
            raise ValueError("consequence_passport_claim.source_observations_list_required")
        observations = tuple(self.source_observations)
        if not observations or not all(
            isinstance(item, ConsequenceReconciliationSourceObservationV1)
            for item in observations
        ):
            raise ValueError("consequence_passport_claim.source_observations_invalid")
        observations = tuple(sorted(observations, key=lambda item: item.source_id))
        source_ids = tuple(item.source_id for item in observations)
        if len(source_ids) != len(set(source_ids)) or source_ids != required:
            raise ValueError("consequence_passport_claim.required_source_set_mismatch")
        binding = _exact_reconciliation_binding(self)
        if any(_exact_reconciliation_binding(item) != binding for item in observations):
            raise ValueError("consequence_passport_claim.binding_mismatch")
        object.__setattr__(self, "source_observations", observations)
        if not isinstance(self.verified, bool):
            raise ValueError("consequence_passport_claim.reconciliation_verified_boolean_required")
        if self.verified is not all(item.verified for item in observations):
            raise ValueError("consequence_passport_claim.verified_not_conjunctive")
        expected = sha256_consequence_passport_value_v2(self._hash_material())
        supplied = str(self.decision_hash or "").strip()
        if supplied and supplied != expected:
            raise ValueError("consequence_passport_claim.reconciliation_decision_hash_mismatch")
        object.__setattr__(self, "decision_hash", expected)

    def _hash_material(self) -> dict[str, Any]:
        return {key: value for key, value in asdict(self).items() if key != "decision_hash"}

    @classmethod
    def issue(cls, **payload: Any) -> "ConsequenceReconciliationDecisionV2":
        return cls(
            **{
                **payload,
                "required_source_ids": tuple(payload.get("required_source_ids") or ()),
                "source_observations": tuple(payload.get("source_observations") or ()),
                "decision_hash": "",
                "schema_version": CONSEQUENCE_RECONCILIATION_DECISION_V2_SCHEMA_VERSION,
            }
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class SQLiteConsequencePassportClaimStore:
    """Immutable SQLite persistence for Passport v2 guard/readback claim facts."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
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
                CREATE TABLE IF NOT EXISTS action_proposal_guard_decisions_v1 (
                    tenant_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    state_version INTEGER NOT NULL,
                    guard_decision_id TEXT NOT NULL,
                    decision_hash TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    schema_version TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, action_id, state_version, guard_decision_id)
                );
                CREATE TABLE IF NOT EXISTS consequence_reconciliation_source_observations_v1 (
                    tenant_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    state_version INTEGER NOT NULL,
                    attempt_id TEXT NOT NULL,
                    source_id TEXT NOT NULL,
                    observation_hash TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    schema_version TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, action_id, state_version, attempt_id, source_id)
                );
                CREATE TABLE IF NOT EXISTS consequence_reconciliation_decisions_v2 (
                    tenant_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    state_version INTEGER NOT NULL,
                    attempt_id TEXT NOT NULL,
                    reconciliation_decision_id TEXT NOT NULL,
                    decision_hash TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    schema_version TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, action_id, state_version, attempt_id)
                );
                """
            )

    @staticmethod
    def _payload(value: Any) -> str:
        return canonical_consequence_passport_json_v2(value.to_dict())

    @staticmethod
    def _stored_guard(row: sqlite3.Row) -> ActionProposalGuardDecisionV1:
        return ActionProposalGuardDecisionV1(**json.loads(str(row[0])))

    @staticmethod
    def _stored_observation(
        row: sqlite3.Row,
    ) -> ConsequenceReconciliationSourceObservationV1:
        return ConsequenceReconciliationSourceObservationV1(
            **json.loads(str(row[0]))
        )

    @staticmethod
    def _stored_decision(row: sqlite3.Row) -> ConsequenceReconciliationDecisionV2:
        payload = dict(json.loads(str(row[0])))
        payload["source_observations"] = tuple(
            ConsequenceReconciliationSourceObservationV1(**item)
            for item in payload["source_observations"]
        )
        return ConsequenceReconciliationDecisionV2(**payload)

    def record_guard_decision(
        self, decision: ActionProposalGuardDecisionV1
    ) -> ActionProposalGuardDecisionV1:
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            return self.record_guard_decision_on_connection(connection, decision)

    def record_guard_decision_on_connection(
        self,
        connection: sqlite3.Connection,
        decision: ActionProposalGuardDecisionV1,
    ) -> ActionProposalGuardDecisionV1:
        """Persist a guard fact in the caller-owned canonical transaction.

        This method neither begins nor commits a transaction.  Callers must
        supply an active transaction against this exact database path so a
        guard fact cannot become a separately committed SQLite sidecar.
        """
        self._assert_connection_is_store_transaction(connection)
        if not isinstance(decision, ActionProposalGuardDecisionV1):
            raise TypeError("consequence_passport_claim.guard_decision_required")
        key = (
            decision.tenant_id,
            decision.action_id,
            decision.state_version,
            decision.guard_decision_id,
        )
        existing = connection.execute(
            """
            SELECT payload_json FROM action_proposal_guard_decisions_v1
             WHERE tenant_id = ? AND action_id = ? AND state_version = ?
               AND guard_decision_id = ?
            """,
            key,
        ).fetchone()
        if existing is not None:
            stored = self._stored_guard(existing)
            if stored.decision_hash != decision.decision_hash or stored != decision:
                raise ValueError(
                    "consequence_passport_claim.guard_decision_replacement_forbidden"
                )
            return stored
        connection.execute(
            """
            INSERT INTO action_proposal_guard_decisions_v1 (
                tenant_id, action_id, state_version, guard_decision_id,
                decision_hash, payload_json, schema_version
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                *key,
                decision.decision_hash,
                self._payload(decision),
                CONSEQUENCE_PASSPORT_CLAIM_RECORD_STORE_SCHEMA_VERSION,
            ),
        )
        return decision

    def guard_decision(
        self,
        *,
        tenant_id: str,
        action_id: str,
        state_version: int,
        guard_decision_id: str,
    ) -> ActionProposalGuardDecisionV1:
        with self._connect() as connection:
            return self.guard_decision_on_connection(
                connection,
                tenant_id=tenant_id,
                action_id=action_id,
                state_version=state_version,
                guard_decision_id=guard_decision_id,
            )

    def guard_decision_on_connection(
        self,
        connection: sqlite3.Connection,
        *,
        tenant_id: str,
        action_id: str,
        state_version: int,
        guard_decision_id: str,
    ) -> ActionProposalGuardDecisionV1:
        """Read one guard fact through the caller-owned SQLite connection."""
        self._assert_connection_is_store_connection(connection)
        key = (
            _identifier(tenant_id, "tenant_id"),
            _identifier(action_id, "action_id"),
            _state_version(state_version),
            _identifier(guard_decision_id, "guard_decision_id"),
        )
        row = connection.execute(
            """
            SELECT payload_json FROM action_proposal_guard_decisions_v1
             WHERE tenant_id = ? AND action_id = ? AND state_version = ?
               AND guard_decision_id = ?
            """,
            key,
        ).fetchone()
        if row is None:
            raise ValueError("consequence_passport_claim.guard_decision_missing")
        return self._stored_guard(row)

    def guard_decision_for_action_state(
        self,
        *,
        tenant_id: str,
        action_id: str,
        state_version: int,
    ) -> ActionProposalGuardDecisionV1:
        """Load the single immutable proposal guard fact for one state.

        A state may not be replayed through Passport assurance when it has no
        guard decision or more than one incompatible decision.  The latter is
        an ambiguity, not a reason to guess which guard decision to trust.
        """

        with self._connect() as connection:
            return self.guard_decision_for_action_state_on_connection(
                connection,
                tenant_id=tenant_id,
                action_id=action_id,
                state_version=state_version,
            )

    def guard_decision_for_action_state_on_connection(
        self,
        connection: sqlite3.Connection,
        *,
        tenant_id: str,
        action_id: str,
        state_version: int,
    ) -> ActionProposalGuardDecisionV1:
        """Read exactly one guard decision through a caller-owned connection."""

        self._assert_connection_is_store_connection(connection)
        key = (
            _identifier(tenant_id, "tenant_id"),
            _identifier(action_id, "action_id"),
            _state_version(state_version),
        )
        rows = connection.execute(
            """
            SELECT payload_json FROM action_proposal_guard_decisions_v1
             WHERE tenant_id = ? AND action_id = ? AND state_version = ?
             ORDER BY guard_decision_id
            """,
            key,
        ).fetchall()
        if not rows:
            raise ValueError("consequence_passport_claim.guard_decision_missing")
        if len(rows) != 1:
            raise ValueError("consequence_passport_claim.guard_decision_ambiguous")
        return self._stored_guard(rows[0])

    def record_source_observation(
        self, observation: ConsequenceReconciliationSourceObservationV1
    ) -> ConsequenceReconciliationSourceObservationV1:
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            return self.record_source_observation_on_connection(connection, observation)

    def record_source_observation_on_connection(
        self,
        connection: sqlite3.Connection,
        observation: ConsequenceReconciliationSourceObservationV1,
    ) -> ConsequenceReconciliationSourceObservationV1:
        """Persist one source-bound readback observation without owning commit."""
        self._assert_connection_is_store_transaction(connection)
        if not isinstance(observation, ConsequenceReconciliationSourceObservationV1):
            raise TypeError("consequence_passport_claim.source_observation_required")
        key = (
            observation.tenant_id,
            observation.action_id,
            observation.state_version,
            observation.attempt_id,
            observation.source_id,
        )
        existing = connection.execute(
            """
            SELECT payload_json
              FROM consequence_reconciliation_source_observations_v1
             WHERE tenant_id = ? AND action_id = ? AND state_version = ?
               AND attempt_id = ? AND source_id = ?
            """,
            key,
        ).fetchone()
        if existing is not None:
            stored = self._stored_observation(existing)
            if stored.observation_hash != observation.observation_hash or stored != observation:
                raise ValueError(
                    "consequence_passport_claim.source_observation_replacement_forbidden"
                )
            return stored
        connection.execute(
            """
            INSERT INTO consequence_reconciliation_source_observations_v1 (
                tenant_id, action_id, state_version, attempt_id, source_id,
                observation_hash, payload_json, schema_version
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                *key,
                observation.observation_hash,
                self._payload(observation),
                CONSEQUENCE_PASSPORT_CLAIM_RECORD_STORE_SCHEMA_VERSION,
            ),
        )
        return observation

    def source_observation(
        self,
        *,
        tenant_id: str,
        action_id: str,
        state_version: int,
        attempt_id: str,
        source_id: str,
    ) -> ConsequenceReconciliationSourceObservationV1:
        with self._connect() as connection:
            return self.source_observation_on_connection(
                connection,
                tenant_id=tenant_id,
                action_id=action_id,
                state_version=state_version,
                attempt_id=attempt_id,
                source_id=source_id,
            )

    def source_observation_on_connection(
        self,
        connection: sqlite3.Connection,
        *,
        tenant_id: str,
        action_id: str,
        state_version: int,
        attempt_id: str,
        source_id: str,
    ) -> ConsequenceReconciliationSourceObservationV1:
        """Read one source observation through the caller-owned connection."""
        self._assert_connection_is_store_connection(connection)
        key = (
            _identifier(tenant_id, "tenant_id"),
            _identifier(action_id, "action_id"),
            _state_version(state_version),
            _identifier(attempt_id, "attempt_id"),
            _identifier(source_id, "source_id"),
        )
        row = connection.execute(
            """
            SELECT payload_json
              FROM consequence_reconciliation_source_observations_v1
             WHERE tenant_id = ? AND action_id = ? AND state_version = ?
               AND attempt_id = ? AND source_id = ?
            """,
            key,
        ).fetchone()
        if row is None:
            raise ValueError("consequence_passport_claim.source_observation_missing")
        return self._stored_observation(row)

    def _persisted_observations_for(
        self, connection: sqlite3.Connection, decision: ConsequenceReconciliationDecisionV2
    ) -> tuple[ConsequenceReconciliationSourceObservationV1, ...]:
        rows = connection.execute(
            """
            SELECT payload_json FROM consequence_reconciliation_source_observations_v1
             WHERE tenant_id = ? AND action_id = ? AND state_version = ?
               AND attempt_id = ?
             ORDER BY source_id
            """,
            (
                decision.tenant_id,
                decision.action_id,
                decision.state_version,
                decision.attempt_id,
            ),
        ).fetchall()
        return tuple(self._stored_observation(row) for row in rows)

    def record_reconciliation_decision(
        self, decision: ConsequenceReconciliationDecisionV2
    ) -> ConsequenceReconciliationDecisionV2:
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            return self.record_reconciliation_decision_on_connection(
                connection, decision
            )

    def record_reconciliation_decision_on_connection(
        self,
        connection: sqlite3.Connection,
        decision: ConsequenceReconciliationDecisionV2,
    ) -> ConsequenceReconciliationDecisionV2:
        """Persist a complete reconciliation decision without owning commit."""
        self._assert_connection_is_store_transaction(connection)
        if not isinstance(decision, ConsequenceReconciliationDecisionV2):
            raise TypeError("consequence_passport_claim.reconciliation_decision_required")
        key = (
            decision.tenant_id,
            decision.action_id,
            decision.state_version,
            decision.attempt_id,
        )
        persisted = self._persisted_observations_for(connection, decision)
        if not persisted or tuple(item.source_id for item in persisted) != decision.required_source_ids:
            if len(persisted) < len(decision.required_source_ids):
                raise ValueError(
                    "consequence_passport_claim.source_observations_not_persisted"
                )
            raise ValueError("consequence_passport_claim.persisted_source_set_mismatch")
        if any(
            _exact_reconciliation_binding(item)
            != _exact_reconciliation_binding(decision)
            for item in persisted
        ):
            raise ValueError("consequence_passport_claim.persisted_source_binding_mismatch")
        expected_hashes = {
            item.source_id: item.observation_hash for item in decision.source_observations
        }
        persisted_hashes = {item.source_id: item.observation_hash for item in persisted}
        if persisted_hashes != expected_hashes:
            raise ValueError(
                "consequence_passport_claim.persisted_source_observation_hash_mismatch"
            )
        existing = connection.execute(
            """
            SELECT payload_json FROM consequence_reconciliation_decisions_v2
             WHERE tenant_id = ? AND action_id = ? AND state_version = ?
               AND attempt_id = ?
            """,
            key,
        ).fetchone()
        if existing is not None:
            stored = self._stored_decision(existing)
            if stored.decision_hash != decision.decision_hash or stored != decision:
                raise ValueError(
                    "consequence_passport_claim.reconciliation_decision_replacement_forbidden"
                )
            return stored
        connection.execute(
            """
            INSERT INTO consequence_reconciliation_decisions_v2 (
                tenant_id, action_id, state_version, attempt_id,
                reconciliation_decision_id, decision_hash, payload_json,
                schema_version
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                *key,
                decision.reconciliation_decision_id,
                decision.decision_hash,
                self._payload(decision),
                CONSEQUENCE_PASSPORT_CLAIM_RECORD_STORE_SCHEMA_VERSION,
            ),
        )
        return decision

    def reconciliation_decision(
        self,
        *,
        tenant_id: str,
        action_id: str,
        state_version: int,
        attempt_id: str,
    ) -> ConsequenceReconciliationDecisionV2:
        with self._connect() as connection:
            return self.reconciliation_decision_on_connection(
                connection,
                tenant_id=tenant_id,
                action_id=action_id,
                state_version=state_version,
                attempt_id=attempt_id,
            )

    def reconciliation_decision_on_connection(
        self,
        connection: sqlite3.Connection,
        *,
        tenant_id: str,
        action_id: str,
        state_version: int,
        attempt_id: str,
    ) -> ConsequenceReconciliationDecisionV2:
        """Read one reconciliation decision through the caller-owned connection."""
        self._assert_connection_is_store_connection(connection)
        key = (
            _identifier(tenant_id, "tenant_id"),
            _identifier(action_id, "action_id"),
            _state_version(state_version),
            _identifier(attempt_id, "attempt_id"),
        )
        row = connection.execute(
            """
            SELECT payload_json FROM consequence_reconciliation_decisions_v2
             WHERE tenant_id = ? AND action_id = ? AND state_version = ?
               AND attempt_id = ?
            """,
            key,
        ).fetchone()
        if row is None:
            raise ValueError("consequence_passport_claim.reconciliation_decision_missing")
        return self._stored_decision(row)

    def _assert_connection_is_store_transaction(
        self, connection: sqlite3.Connection
    ) -> None:
        self._assert_connection_is_store_connection(connection)
        if not connection.in_transaction:
            raise ValueError("consequence_passport_claim.connection_transaction_required")

    def _assert_connection_is_store_connection(
        self, connection: sqlite3.Connection
    ) -> None:
        if not isinstance(connection, sqlite3.Connection):
            raise TypeError("consequence_passport_claim.connection_required")
        rows = connection.execute("PRAGMA database_list").fetchall()
        main_path = ""
        for row in rows:
            if str(row[1]) == "main":
                main_path = str(row[2] or "")
                break
        if not main_path or Path(main_path).resolve() != self.path.resolve():
            raise ValueError("consequence_passport_claim.connection_store_mismatch")


__all__ = [
    "ACTION_PROPOSAL_GUARD_DECISION_V1_SCHEMA_VERSION",
    "CONSEQUENCE_RECONCILIATION_DECISION_V2_SCHEMA_VERSION",
    "CONSEQUENCE_RECONCILIATION_SOURCE_OBSERVATION_V1_SCHEMA_VERSION",
    "CONSEQUENCE_PASSPORT_CLAIM_RECORD_STORE_SCHEMA_VERSION",
    "ActionProposalGuardDecisionV1",
    "ConsequenceReconciliationDecisionV2",
    "ConsequenceReconciliationSourceObservationV1",
    "SQLiteConsequencePassportClaimStore",
]
