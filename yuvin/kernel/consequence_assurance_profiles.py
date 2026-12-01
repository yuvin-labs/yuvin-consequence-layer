"""Immutable action/workflow assurance profiles for Consequence Passport v2.

An assurance profile describes what a consequential action must prove before a
Passport can be issued.  It is deliberately separate from connector
qualification: a connector describes a qualified integration, while this
profile describes the complete action assurance requirement across guard,
reconciliation, and lifecycle proof.

This foundation owns no action state transitions.  Proposal intake will bind
one active, exact profile to an action in its canonical creation transaction.
"""
from __future__ import annotations

import json
import re
import sqlite3
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterator, Mapping

from yuvin.kernel.action_lifecycle import ActionState
from yuvin.kernel.action_proposal_intake_contracts import (
    ConnectorActionContractSnapshotV2,
    canonical_json,
)
from yuvin.kernel.consequence_passport_contracts_v2 import (
    compute_consequence_assurance_profile_hash_v2,
    sha256_consequence_passport_value_v2,
)


CONSEQUENCE_ASSURANCE_PROFILE_SCHEMA_VERSION = (
    "yuvin.consequence_assurance_profile.v1"
)
ACTION_ASSURANCE_PROFILE_BINDING_SCHEMA_VERSION = (
    "yuvin.action_assurance_profile_binding.v1"
)
CONSEQUENCE_ASSURANCE_PROFILE_STORE_SCHEMA_VERSION = (
    "yuvin.consequence_assurance_profile_store.v1"
)

_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_IDENTIFIER_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.:@/-]{0,191}$")


def _required(value: Any, name: str) -> str:
    text = str(value or "").strip()
    if not text:
        raise ValueError(f"consequence_assurance_profile.{name}_required")
    return text


def _identifier(value: Any, name: str) -> str:
    text = _required(value, name)
    if not _IDENTIFIER_RE.fullmatch(text):
        raise ValueError(f"consequence_assurance_profile.{name}_invalid")
    return text


def _sha256(value: Any, name: str) -> str:
    digest = _required(value, name)
    if not _SHA256_RE.fullmatch(digest):
        raise ValueError(f"consequence_assurance_profile.{name}_invalid")
    return digest


def _unique_identifiers(values: Any, name: str) -> tuple[str, ...]:
    if not isinstance(values, (tuple, list)):
        raise ValueError(f"consequence_assurance_profile.{name}_list_required")
    normalized = tuple(_identifier(value, f"{name}.item") for value in values)
    if not normalized:
        raise ValueError(f"consequence_assurance_profile.{name}_required")
    if len(normalized) != len(set(normalized)):
        raise ValueError(f"consequence_assurance_profile.{name}_duplicate")
    return normalized


def _contract_field(contract: Any, name: str) -> str:
    if isinstance(contract, Mapping):
        value = contract.get(name)
    else:
        value = getattr(contract, name, None)
    return str(value or "").strip()


@dataclass(frozen=True)
class ConsequenceAssuranceProfileV1:
    """An immutable assurance revision for one exact connector action."""

    tenant_id: str
    environment_id: str
    profile_id: str
    revision_id: str
    connector_id: str
    action_type: str
    action_contract_hash: str
    guard_decision_required: bool
    required_reconciliation_sources: tuple[str, ...]
    required_transition_states: tuple[str, ...]
    required_evidence_requirements: tuple[str, ...]
    required_reservation_types: tuple[str, ...]
    max_blocking_open_obligations: int
    profile_hash: str = ""
    schema_version: str = CONSEQUENCE_ASSURANCE_PROFILE_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.schema_version != CONSEQUENCE_ASSURANCE_PROFILE_SCHEMA_VERSION:
            raise ValueError("consequence_assurance_profile.schema_version_mismatch")
        for name in (
            "tenant_id",
            "environment_id",
            "profile_id",
            "revision_id",
            "connector_id",
            "action_type",
        ):
            object.__setattr__(self, name, _identifier(getattr(self, name), name))
        object.__setattr__(
            self,
            "action_contract_hash",
            _sha256(self.action_contract_hash, "action_contract_hash"),
        )
        if not isinstance(self.guard_decision_required, bool):
            raise ValueError("consequence_assurance_profile.guard_decision_required_boolean")
        object.__setattr__(
            self,
            "required_reconciliation_sources",
            _unique_identifiers(
                self.required_reconciliation_sources,
                "required_reconciliation_sources",
            ),
        )
        states = _unique_identifiers(
            self.required_transition_states,
            "required_transition_states",
        )
        allowed_states = {state.value for state in ActionState}
        if any(state not in allowed_states for state in states):
            raise ValueError("consequence_assurance_profile.required_transition_state_unknown")
        if ActionState.VERIFIED.value not in states:
            raise ValueError("consequence_assurance_profile.verified_transition_required")
        object.__setattr__(self, "required_transition_states", states)
        object.__setattr__(
            self,
            "required_evidence_requirements",
            _unique_identifiers(
                self.required_evidence_requirements,
                "required_evidence_requirements",
            ),
        )
        object.__setattr__(
            self,
            "required_reservation_types",
            _unique_identifiers(
                self.required_reservation_types,
                "required_reservation_types",
            ),
        )
        if (
            isinstance(self.max_blocking_open_obligations, bool)
            or not isinstance(self.max_blocking_open_obligations, int)
            or self.max_blocking_open_obligations < 0
        ):
            raise ValueError(
                "consequence_assurance_profile.max_blocking_open_obligations_invalid"
            )
        expected = compute_consequence_assurance_profile_hash_v2(
            self._hash_material()
        )
        supplied = str(self.profile_hash or "").strip()
        if supplied and supplied != expected:
            raise ValueError("consequence_assurance_profile.profile_hash_mismatch")
        object.__setattr__(self, "profile_hash", expected)

    def _hash_material(self) -> dict[str, Any]:
        return {
            "profile_id": self.profile_id,
            "revision_id": self.revision_id,
            "public_requirements": self.public_requirements(),
        }

    def public_requirements(self) -> dict[str, Any]:
        """The complete portable requirement set for a bound action profile.

        This is the one shape whose hash appears in both the durable profile
        revision and the signed Passport v2 payload. Tenant and action binding
        are carried separately by the immutable action binding and subject.
        """

        return {
            "guard_required": self.guard_decision_required,
            "required_transition_states": list(self.required_transition_states),
            "required_reconciliation_sources": list(
                self.required_reconciliation_sources
            ),
            "required_reservation_types": list(self.required_reservation_types),
            "max_blocking_open_obligations": self.max_blocking_open_obligations,
            "required_evidence_requirements": list(
                self.required_evidence_requirements
            ),
        }

    def to_passport_profile(self) -> dict[str, Any]:
        """Return the profile section consumed by the shared v2 validator."""

        return {
            "profile_id": self.profile_id,
            "revision_id": self.revision_id,
            "public_requirements": self.public_requirements(),
            "profile_hash": self.profile_hash,
        }

    @classmethod
    def issue(cls, **payload: Any) -> "ConsequenceAssuranceProfileV1":
        base = {
            **payload,
            "required_reconciliation_sources": tuple(
                payload.get("required_reconciliation_sources") or ()
            ),
            "required_transition_states": tuple(
                payload.get("required_transition_states") or ()
            ),
            "required_evidence_requirements": tuple(
                payload.get("required_evidence_requirements") or ()
            ),
            "required_reservation_types": tuple(
                payload.get("required_reservation_types") or ()
            ),
            "schema_version": CONSEQUENCE_ASSURANCE_PROFILE_SCHEMA_VERSION,
            "profile_hash": "",
        }
        candidate = cls(**base)
        return candidate

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def assert_matches_contract(
        self,
        contract: ConnectorActionContractSnapshotV2 | Mapping[str, Any],
    ) -> None:
        if _contract_field(contract, "connector_id") != self.connector_id:
            raise ValueError("consequence_assurance_profile.contract_connector_mismatch")
        if _contract_field(contract, "action_type") != self.action_type:
            raise ValueError("consequence_assurance_profile.contract_action_type_mismatch")
        if _contract_field(contract, "contract_hash") != self.action_contract_hash:
            raise ValueError("consequence_assurance_profile.contract_hash_mismatch")


@dataclass(frozen=True)
class ActionAssuranceProfileBindingV1:
    """The immutable profile revision bound to one canonical action."""

    tenant_id: str
    action_id: str
    environment_id: str
    profile_id: str
    profile_revision_id: str
    profile_hash: str
    connector_id: str
    action_type: str
    action_contract_hash: str
    binding_hash: str = ""
    schema_version: str = ACTION_ASSURANCE_PROFILE_BINDING_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.schema_version != ACTION_ASSURANCE_PROFILE_BINDING_SCHEMA_VERSION:
            raise ValueError("action_assurance_profile_binding.schema_version_mismatch")
        for name in (
            "tenant_id",
            "action_id",
            "environment_id",
            "profile_id",
            "profile_revision_id",
            "connector_id",
            "action_type",
        ):
            object.__setattr__(self, name, _identifier(getattr(self, name), name))
        object.__setattr__(self, "profile_hash", _sha256(self.profile_hash, "profile_hash"))
        object.__setattr__(
            self,
            "action_contract_hash",
            _sha256(self.action_contract_hash, "action_contract_hash"),
        )
        expected = sha256_consequence_passport_value_v2(self._hash_material())
        supplied = str(self.binding_hash or "").strip()
        if supplied and supplied != expected:
            raise ValueError("action_assurance_profile_binding.binding_hash_mismatch")
        object.__setattr__(self, "binding_hash", expected)

    def _hash_material(self) -> dict[str, Any]:
        return {
            key: value
            for key, value in asdict(self).items()
            if key != "binding_hash"
        }

    @classmethod
    def issue(
        cls,
        *,
        tenant_id: str,
        action_id: str,
        profile: ConsequenceAssuranceProfileV1,
        contract: ConnectorActionContractSnapshotV2 | Mapping[str, Any],
    ) -> "ActionAssuranceProfileBindingV1":
        if not isinstance(profile, ConsequenceAssuranceProfileV1):
            raise TypeError("action_assurance_profile_binding.profile_required")
        normalized_tenant = _identifier(tenant_id, "tenant_id")
        if profile.tenant_id != normalized_tenant:
            raise ValueError("action_assurance_profile_binding.profile_tenant_mismatch")
        profile.assert_matches_contract(contract)
        return cls(
            tenant_id=normalized_tenant,
            action_id=action_id,
            environment_id=profile.environment_id,
            profile_id=profile.profile_id,
            profile_revision_id=profile.revision_id,
            profile_hash=profile.profile_hash,
            connector_id=profile.connector_id,
            action_type=profile.action_type,
            action_contract_hash=profile.action_contract_hash,
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class SQLiteConsequenceAssuranceProfileStore:
    """Immutable profile revisions, exact active selection, and action binding."""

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
                CREATE TABLE IF NOT EXISTS consequence_assurance_profile_revisions_v1 (
                    tenant_id TEXT NOT NULL,
                    environment_id TEXT NOT NULL,
                    profile_id TEXT NOT NULL,
                    revision_id TEXT NOT NULL,
                    connector_id TEXT NOT NULL,
                    action_type TEXT NOT NULL,
                    profile_hash TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    schema_version TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, environment_id, profile_id, revision_id)
                );
                CREATE TABLE IF NOT EXISTS consequence_assurance_profile_active_v1 (
                    tenant_id TEXT NOT NULL,
                    environment_id TEXT NOT NULL,
                    connector_id TEXT NOT NULL,
                    action_type TEXT NOT NULL,
                    profile_id TEXT NOT NULL,
                    revision_id TEXT NOT NULL,
                    profile_hash TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, environment_id, connector_id, action_type),
                    FOREIGN KEY (tenant_id, environment_id, profile_id, revision_id)
                        REFERENCES consequence_assurance_profile_revisions_v1 (
                            tenant_id, environment_id, profile_id, revision_id
                        )
                );
                CREATE TABLE IF NOT EXISTS action_assurance_profile_bindings_v1 (
                    tenant_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    binding_hash TEXT NOT NULL,
                    profile_hash TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    schema_version TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, action_id)
                );
                """
            )

    def activate(
        self, profile: ConsequenceAssuranceProfileV1
    ) -> ConsequenceAssuranceProfileV1:
        if not isinstance(profile, ConsequenceAssuranceProfileV1):
            raise TypeError("consequence_assurance_profile.profile_required")
        revision_key = (
            profile.tenant_id,
            profile.environment_id,
            profile.profile_id,
            profile.revision_id,
        )
        active_key = (
            profile.tenant_id,
            profile.environment_id,
            profile.connector_id,
            profile.action_type,
        )
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                """
                SELECT payload_json, profile_hash
                  FROM consequence_assurance_profile_revisions_v1
                 WHERE tenant_id = ? AND environment_id = ?
                   AND profile_id = ? AND revision_id = ?
                """,
                revision_key,
            ).fetchone()
            if existing is not None:
                if str(existing["profile_hash"]) != profile.profile_hash:
                    raise ValueError("consequence_assurance_profile.revision_identity_drift")
                stored = ConsequenceAssuranceProfileV1(
                    **json.loads(str(existing["payload_json"]))
                )
                if stored != profile:
                    raise ValueError("consequence_assurance_profile.revision_identity_drift")
            else:
                connection.execute(
                    """
                    INSERT INTO consequence_assurance_profile_revisions_v1 (
                        tenant_id, environment_id, profile_id, revision_id,
                        connector_id, action_type, profile_hash, payload_json,
                        schema_version
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        *revision_key,
                        profile.connector_id,
                        profile.action_type,
                        profile.profile_hash,
                        canonical_json(profile.to_dict()),
                        CONSEQUENCE_ASSURANCE_PROFILE_STORE_SCHEMA_VERSION,
                    ),
                )
            connection.execute(
                """
                INSERT INTO consequence_assurance_profile_active_v1 (
                    tenant_id, environment_id, connector_id, action_type,
                    profile_id, revision_id, profile_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(tenant_id, environment_id, connector_id, action_type)
                DO UPDATE SET
                    profile_id = excluded.profile_id,
                    revision_id = excluded.revision_id,
                    profile_hash = excluded.profile_hash
                """,
                (*active_key, profile.profile_id, profile.revision_id, profile.profile_hash),
            )
        return profile

    def resolve_active_for_contract(
        self,
        *,
        tenant_id: str,
        environment_id: str,
        contract: ConnectorActionContractSnapshotV2 | Mapping[str, Any],
    ) -> ConsequenceAssuranceProfileV1:
        tenant = _identifier(tenant_id, "tenant_id")
        environment = _identifier(environment_id, "environment_id")
        connector = _identifier(_contract_field(contract, "connector_id"), "connector_id")
        action = _identifier(_contract_field(contract, "action_type"), "action_type")
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT revision.payload_json, active.profile_hash
                  FROM consequence_assurance_profile_active_v1 active
                  JOIN consequence_assurance_profile_revisions_v1 revision
                    ON revision.tenant_id = active.tenant_id
                   AND revision.environment_id = active.environment_id
                   AND revision.profile_id = active.profile_id
                   AND revision.revision_id = active.revision_id
                 WHERE active.tenant_id = ? AND active.environment_id = ?
                   AND active.connector_id = ? AND active.action_type = ?
                """,
                (tenant, environment, connector, action),
            ).fetchone()
        if row is None:
            raise ValueError("consequence_assurance_profile.active_profile_missing")
        profile = ConsequenceAssuranceProfileV1(
            **json.loads(str(row["payload_json"]))
        )
        if profile.profile_hash != str(row["profile_hash"]):
            raise ValueError("consequence_assurance_profile.active_profile_identity_drift")
        profile.assert_matches_contract(contract)
        return profile

    def bind_action(
        self,
        binding: ActionAssuranceProfileBindingV1,
    ) -> ActionAssuranceProfileBindingV1:
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            return self.bind_action_on_connection(connection, binding)

    def bind_action_on_connection(
        self,
        connection: sqlite3.Connection,
        binding: ActionAssuranceProfileBindingV1,
        *,
        contract: ConnectorActionContractSnapshotV2 | Mapping[str, Any] | None = None,
    ) -> ActionAssuranceProfileBindingV1:
        """Write one immutable action binding using a caller-owned transaction.

        Canonical proposal intake creates the action record, descriptor,
        envelope, idempotency row, and this binding in one SQLite transaction.
        This method deliberately neither begins nor commits a transaction: the
        caller remains the only owner of the full creation bundle.
        """

        if not isinstance(connection, sqlite3.Connection):
            raise TypeError("action_assurance_profile_binding.connection_required")
        if not isinstance(binding, ActionAssuranceProfileBindingV1):
            raise TypeError("action_assurance_profile_binding.binding_required")
        self._assert_connection_is_store_connection(connection)
        if contract is not None:
            self._assert_binding_matches_contract(binding, contract)

        key = (binding.tenant_id, binding.action_id)
        existing = connection.execute(
            """
            SELECT binding_hash, payload_json
              FROM action_assurance_profile_bindings_v1
             WHERE tenant_id = ? AND action_id = ?
            """,
            key,
        ).fetchone()
        if existing is not None:
            if str(existing["binding_hash"]) != binding.binding_hash:
                raise ValueError(
                    "action_assurance_profile_binding.action_binding_replacement_forbidden"
                )
            stored = ActionAssuranceProfileBindingV1(
                **json.loads(str(existing["payload_json"]))
            )
            if stored != binding:
                raise ValueError(
                    "action_assurance_profile_binding.action_binding_replacement_forbidden"
                )
            return stored

        revision = connection.execute(
            """
            SELECT payload_json FROM consequence_assurance_profile_revisions_v1
             WHERE tenant_id = ? AND environment_id = ?
               AND profile_id = ? AND revision_id = ?
            """,
            (
                binding.tenant_id,
                binding.environment_id,
                binding.profile_id,
                binding.profile_revision_id,
            ),
        ).fetchone()
        if revision is None:
            raise ValueError("action_assurance_profile_binding.profile_revision_missing")
        profile = ConsequenceAssuranceProfileV1(
            **json.loads(str(revision["payload_json"]))
        )
        if (
            profile.profile_hash != binding.profile_hash
            or profile.connector_id != binding.connector_id
            or profile.action_type != binding.action_type
            or profile.action_contract_hash != binding.action_contract_hash
        ):
            raise ValueError("action_assurance_profile_binding.profile_binding_mismatch")
        if contract is not None:
            profile.assert_matches_contract(contract)
            active_rows = connection.execute(
                """
                SELECT profile_id, revision_id, profile_hash
                  FROM consequence_assurance_profile_active_v1
                 WHERE tenant_id = ? AND environment_id = ?
                   AND connector_id = ? AND action_type = ?
                """,
                (
                    binding.tenant_id,
                    binding.environment_id,
                    binding.connector_id,
                    binding.action_type,
                ),
            ).fetchall()
            if not active_rows:
                raise ValueError("action_assurance_profile_binding.active_profile_missing")
            if len(active_rows) != 1:
                raise ValueError("action_assurance_profile_binding.active_profile_ambiguous")
            active = active_rows[0]
            if (
                str(active["profile_id"]) != binding.profile_id
                or str(active["revision_id"]) != binding.profile_revision_id
                or str(active["profile_hash"]) != binding.profile_hash
            ):
                raise ValueError("action_assurance_profile_binding.active_profile_mismatch")
        connection.execute(
            """
            INSERT INTO action_assurance_profile_bindings_v1 (
                tenant_id, action_id, binding_hash, profile_hash,
                payload_json, schema_version
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                binding.tenant_id,
                binding.action_id,
                binding.binding_hash,
                binding.profile_hash,
                canonical_json(binding.to_dict()),
                CONSEQUENCE_ASSURANCE_PROFILE_STORE_SCHEMA_VERSION,
            ),
        )
        return binding

    def _assert_connection_is_store_connection(
        self, connection: sqlite3.Connection
    ) -> None:
        rows = connection.execute("PRAGMA database_list").fetchall()
        main_path = ""
        for row in rows:
            if str(row[1]) == "main":
                main_path = str(row[2] or "")
                break
        if not main_path:
            raise ValueError("action_assurance_profile_binding.connection_store_mismatch")
        if Path(main_path).resolve() != self.path.resolve():
            raise ValueError("action_assurance_profile_binding.connection_store_mismatch")

    @staticmethod
    def _assert_binding_matches_contract(
        binding: ActionAssuranceProfileBindingV1,
        contract: ConnectorActionContractSnapshotV2 | Mapping[str, Any],
    ) -> None:
        if (
            binding.connector_id != _contract_field(contract, "connector_id")
            or binding.action_type != _contract_field(contract, "action_type")
            or binding.action_contract_hash != _contract_field(contract, "contract_hash")
        ):
            raise ValueError("action_assurance_profile_binding.contract_mismatch")

    def binding_for_action(
        self, *, tenant_id: str, action_id: str
    ) -> ActionAssuranceProfileBindingV1:
        tenant = _identifier(tenant_id, "tenant_id")
        action = _identifier(action_id, "action_id")
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT payload_json FROM action_assurance_profile_bindings_v1
                 WHERE tenant_id = ? AND action_id = ?
                """,
                (tenant, action),
            ).fetchone()
        if row is None:
            raise ValueError("action_assurance_profile_binding.action_binding_missing")
        return ActionAssuranceProfileBindingV1(
            **json.loads(str(row["payload_json"]))
        )

    def profile_for_action(
        self, *, tenant_id: str, action_id: str
    ) -> ConsequenceAssuranceProfileV1:
        """Load the immutable profile revision bound to one action.

        This intentionally does not resolve the current active profile.  A
        replay must inspect the exact revision selected during canonical
        creation, even after an operator activates a later revision.
        """

        tenant = _identifier(tenant_id, "tenant_id")
        action = _identifier(action_id, "action_id")
        with self._connect() as connection:
            binding_row = connection.execute(
                """
                SELECT payload_json FROM action_assurance_profile_bindings_v1
                 WHERE tenant_id = ? AND action_id = ?
                """,
                (tenant, action),
            ).fetchone()
            if binding_row is None:
                raise ValueError("action_assurance_profile_binding.profile_revision_missing")
            binding = ActionAssuranceProfileBindingV1(
                **json.loads(str(binding_row["payload_json"]))
            )
            profile_row = connection.execute(
                """
                SELECT payload_json FROM consequence_assurance_profile_revisions_v1
                 WHERE tenant_id = ? AND environment_id = ?
                   AND profile_id = ? AND revision_id = ?
                """,
                (
                    binding.tenant_id,
                    binding.environment_id,
                    binding.profile_id,
                    binding.profile_revision_id,
                ),
            ).fetchone()
            if profile_row is None:
                raise ValueError("action_assurance_profile_binding.profile_revision_missing")
            profile = ConsequenceAssuranceProfileV1(
                **json.loads(str(profile_row["payload_json"]))
            )
        if (
            binding.tenant_id != tenant
            or binding.action_id != action
            or profile.tenant_id != binding.tenant_id
            or profile.environment_id != binding.environment_id
            or profile.profile_id != binding.profile_id
            or profile.revision_id != binding.profile_revision_id
            or profile.profile_hash != binding.profile_hash
            or profile.connector_id != binding.connector_id
            or profile.action_type != binding.action_type
            or profile.action_contract_hash != binding.action_contract_hash
        ):
            raise ValueError("action_assurance_profile_binding.profile_binding_mismatch")
        return profile


__all__ = [
    "ACTION_ASSURANCE_PROFILE_BINDING_SCHEMA_VERSION",
    "CONSEQUENCE_ASSURANCE_PROFILE_SCHEMA_VERSION",
    "CONSEQUENCE_ASSURANCE_PROFILE_STORE_SCHEMA_VERSION",
    "ActionAssuranceProfileBindingV1",
    "ConsequenceAssuranceProfileV1",
    "SQLiteConsequenceAssuranceProfileStore",
]
