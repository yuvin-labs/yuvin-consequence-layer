"""PostgreSQL persistence for immutable Consequence Passport assurance profiles.

This repository deliberately shares the canonical PostgreSQL action-store pool
and schema.  It has no action-transition authority and never opens a SQLite
sidecar.  Proposal intake will later use its profile resolution and action
binding operations from the canonical proposal-creation transaction.
"""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from yuvin.kernel.action_proposal_intake_contracts import (
    ConnectorActionContractSnapshotV2,
)
from yuvin.kernel.consequence_assurance_profiles import (
    CONSEQUENCE_ASSURANCE_PROFILE_STORE_SCHEMA_VERSION,
    ActionAssuranceProfileBindingV1,
    ConsequenceAssuranceProfileV1,
    _contract_field,
    _identifier,
)
from yuvin.kernel.postgresql_action_state_store import (
    PostgreSQLActionStateStore,
)


def _jsonb(payload: Mapping[str, Any]) -> Any:
    """Import the optional PostgreSQL encoder only when this store writes."""

    from psycopg.types.json import Jsonb

    return Jsonb(dict(payload))


class PostgreSQLConsequenceAssuranceProfileStore:
    """Immutable profile revisions, exact active selection, and action binding.

    The method contracts intentionally mirror
    :class:`SQLiteConsequenceAssuranceProfileStore`.  Activation and action
    binding take transaction-scoped advisory locks so two application
    processes cannot replace an immutable revision or action binding by racing
    each other.
    """

    def __init__(self, state_store: PostgreSQLActionStateStore) -> None:
        if not isinstance(state_store, PostgreSQLActionStateStore):
            raise TypeError("consequence_assurance_profile.postgresql_state_store_required")
        self.state_store = state_store
        with state_store._transaction() as connection:
            for statement in (
                """
                CREATE TABLE IF NOT EXISTS consequence_assurance_profile_revisions_v1 (
                    tenant_id TEXT NOT NULL,
                    environment_id TEXT NOT NULL,
                    profile_id TEXT NOT NULL,
                    revision_id TEXT NOT NULL,
                    connector_id TEXT NOT NULL,
                    action_type TEXT NOT NULL,
                    profile_hash TEXT NOT NULL,
                    payload_json JSONB NOT NULL,
                    schema_version TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, environment_id, profile_id, revision_id)
                )
                """,
                """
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
                )
                """,
                """
                CREATE TABLE IF NOT EXISTS action_assurance_profile_bindings_v1 (
                    tenant_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    binding_hash TEXT NOT NULL,
                    profile_hash TEXT NOT NULL,
                    payload_json JSONB NOT NULL,
                    schema_version TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, action_id)
                )
                """,
            ):
                connection.execute(statement)
            connection.execute(
                """
                INSERT INTO schema_migrations (component, schema_version)
                VALUES ('consequence_assurance_profile_store_v1', %s)
                ON CONFLICT (component) DO UPDATE
                  SET schema_version = EXCLUDED.schema_version,
                      applied_at = clock_timestamp()
                """,
                (CONSEQUENCE_ASSURANCE_PROFILE_STORE_SCHEMA_VERSION,),
            )

    @staticmethod
    def _profile_revision_lock_key(profile: ConsequenceAssuranceProfileV1) -> str:
        return ":".join(
            (
                "consequence-assurance-profile-revision",
                profile.tenant_id,
                profile.environment_id,
                profile.profile_id,
                profile.revision_id,
            )
        )

    @staticmethod
    def _active_profile_lock_key(profile: ConsequenceAssuranceProfileV1) -> str:
        return ":".join(
            (
                "consequence-assurance-profile-active",
                profile.tenant_id,
                profile.environment_id,
                profile.connector_id,
                profile.action_type,
            )
        )

    @staticmethod
    def _action_binding_lock_key(binding: ActionAssuranceProfileBindingV1) -> str:
        return ":".join(
            (
                "action-assurance-profile-binding",
                binding.tenant_id,
                binding.action_id,
            )
        )

    @staticmethod
    def _profile_from_row(row: Mapping[str, Any]) -> ConsequenceAssuranceProfileV1:
        return ConsequenceAssuranceProfileV1(**dict(row["payload_json"]))

    @staticmethod
    def _binding_from_row(
        row: Mapping[str, Any],
    ) -> ActionAssuranceProfileBindingV1:
        return ActionAssuranceProfileBindingV1(**dict(row["payload_json"]))

    def activate(
        self,
        profile: ConsequenceAssuranceProfileV1,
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
        with self.state_store._transaction() as connection:
            self.state_store._lock_keys(
                connection,
                self._profile_revision_lock_key(profile),
                self._active_profile_lock_key(profile),
            )
            existing = connection.execute(
                """
                SELECT payload_json, profile_hash
                  FROM consequence_assurance_profile_revisions_v1
                 WHERE tenant_id = %s AND environment_id = %s
                   AND profile_id = %s AND revision_id = %s
                 FOR UPDATE
                """,
                revision_key,
            ).fetchone()
            if existing is not None:
                if str(existing["profile_hash"]) != profile.profile_hash:
                    raise ValueError("consequence_assurance_profile.revision_identity_drift")
                stored = self._profile_from_row(existing)
                if stored != profile:
                    raise ValueError("consequence_assurance_profile.revision_identity_drift")
            else:
                connection.execute(
                    """
                    INSERT INTO consequence_assurance_profile_revisions_v1 (
                        tenant_id, environment_id, profile_id, revision_id,
                        connector_id, action_type, profile_hash, payload_json,
                        schema_version
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        *revision_key,
                        profile.connector_id,
                        profile.action_type,
                        profile.profile_hash,
                        _jsonb(profile.to_dict()),
                        CONSEQUENCE_ASSURANCE_PROFILE_STORE_SCHEMA_VERSION,
                    ),
                )
            connection.execute(
                """
                INSERT INTO consequence_assurance_profile_active_v1 (
                    tenant_id, environment_id, connector_id, action_type,
                    profile_id, revision_id, profile_hash
                ) VALUES (%s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (tenant_id, environment_id, connector_id, action_type)
                DO UPDATE SET
                    profile_id = EXCLUDED.profile_id,
                    revision_id = EXCLUDED.revision_id,
                    profile_hash = EXCLUDED.profile_hash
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
        with self.state_store._transaction() as connection:
            row = connection.execute(
                """
                SELECT revision.payload_json, active.profile_hash
                  FROM consequence_assurance_profile_active_v1 active
                  JOIN consequence_assurance_profile_revisions_v1 revision
                    ON revision.tenant_id = active.tenant_id
                   AND revision.environment_id = active.environment_id
                   AND revision.profile_id = active.profile_id
                   AND revision.revision_id = active.revision_id
                 WHERE active.tenant_id = %s AND active.environment_id = %s
                   AND active.connector_id = %s AND active.action_type = %s
                """,
                (tenant, environment, connector, action),
            ).fetchone()
        if row is None:
            raise ValueError("consequence_assurance_profile.active_profile_missing")
        profile = self._profile_from_row(row)
        if profile.profile_hash != str(row["profile_hash"]):
            raise ValueError("consequence_assurance_profile.active_profile_identity_drift")
        profile.assert_matches_contract(contract)
        return profile

    def bind_action(
        self,
        binding: ActionAssuranceProfileBindingV1,
    ) -> ActionAssuranceProfileBindingV1:
        if not isinstance(binding, ActionAssuranceProfileBindingV1):
            raise TypeError("action_assurance_profile_binding.binding_required")
        key = (binding.tenant_id, binding.action_id)
        with self.state_store._transaction() as connection:
            self.state_store._lock_keys(
                connection,
                self._action_binding_lock_key(binding),
                ":".join(
                    (
                        "consequence-assurance-profile-revision",
                        binding.tenant_id,
                        binding.environment_id,
                        binding.profile_id,
                        binding.profile_revision_id,
                    )
                ),
            )
            existing = connection.execute(
                """
                SELECT binding_hash, payload_json
                  FROM action_assurance_profile_bindings_v1
                 WHERE tenant_id = %s AND action_id = %s
                 FOR UPDATE
                """,
                key,
            ).fetchone()
            if existing is not None:
                if str(existing["binding_hash"]) != binding.binding_hash:
                    raise ValueError(
                        "action_assurance_profile_binding.action_binding_replacement_forbidden"
                    )
                stored = self._binding_from_row(existing)
                if stored != binding:
                    raise ValueError(
                        "action_assurance_profile_binding.action_binding_replacement_forbidden"
                    )
                return stored
            revision = connection.execute(
                """
                SELECT payload_json FROM consequence_assurance_profile_revisions_v1
                 WHERE tenant_id = %s AND environment_id = %s
                   AND profile_id = %s AND revision_id = %s
                 FOR KEY SHARE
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
            profile = self._profile_from_row(revision)
            if (
                profile.profile_hash != binding.profile_hash
                or profile.connector_id != binding.connector_id
                or profile.action_type != binding.action_type
                or profile.action_contract_hash != binding.action_contract_hash
            ):
                raise ValueError("action_assurance_profile_binding.profile_binding_mismatch")
            connection.execute(
                """
                INSERT INTO action_assurance_profile_bindings_v1 (
                    tenant_id, action_id, binding_hash, profile_hash,
                    payload_json, schema_version
                ) VALUES (%s, %s, %s, %s, %s, %s)
                """,
                (
                    binding.tenant_id,
                    binding.action_id,
                    binding.binding_hash,
                    binding.profile_hash,
                    _jsonb(binding.to_dict()),
                    CONSEQUENCE_ASSURANCE_PROFILE_STORE_SCHEMA_VERSION,
                ),
            )
        return binding

    def binding_for_action(
        self,
        *,
        tenant_id: str,
        action_id: str,
    ) -> ActionAssuranceProfileBindingV1:
        tenant = _identifier(tenant_id, "tenant_id")
        action = _identifier(action_id, "action_id")
        with self.state_store._transaction() as connection:
            row = connection.execute(
                """
                SELECT payload_json FROM action_assurance_profile_bindings_v1
                 WHERE tenant_id = %s AND action_id = %s
                """,
                (tenant, action),
            ).fetchone()
        if row is None:
            raise ValueError("action_assurance_profile_binding.action_binding_missing")
        return self._binding_from_row(row)


__all__ = ["PostgreSQLConsequenceAssuranceProfileStore"]
