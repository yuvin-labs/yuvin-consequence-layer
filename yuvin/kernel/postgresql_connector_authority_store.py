"""Shared PostgreSQL connector connection and qualification authority."""
from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timezone
from typing import Any, Callable, Mapping

from yuvin.kernel.connector_connections import (
    ConnectionBindingV1,
    _CONNECTION_STATUSES,
    _iso as _connection_iso,
    _string_tuple,
    _text as _connection_text,
)
from yuvin.kernel.connector_consequence_profiles import (
    ConnectorActionQualificationV1,
    ConnectorQualificationActivationContextV1,
    _TIERS,
    _iso as _qualification_iso,
    _text as _qualification_text,
    _utc,
    validate_external_qualification_evidence,
)
from yuvin.kernel.action_proposal_intake_contracts import (
    sha256_payload,
)
from yuvin.kernel.postgresql_action_state_store import (
    PostgreSQLActionStateStore,
)


def _jsonb(payload: Any) -> Any:
    from psycopg.types.json import Jsonb

    return Jsonb(payload)


class PostgreSQLConnectionBindingStore:
    def __init__(self, state_store: PostgreSQLActionStateStore) -> None:
        self.state_store = state_store
        with state_store._transaction() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS connector_connection_bindings (
                    tenant_id TEXT NOT NULL,
                    connection_id TEXT NOT NULL,
                    state_version BIGINT NOT NULL,
                    status TEXT NOT NULL,
                    binding_hash TEXT NOT NULL,
                    payload_json JSONB NOT NULL,
                    PRIMARY KEY (tenant_id, connection_id)
                )
                """
            )
            connection.execute(
                """
                CREATE UNIQUE INDEX IF NOT EXISTS
                    idx_connector_connection_binding_hash
                ON connector_connection_bindings (tenant_id, binding_hash)
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS connector_connection_events (
                    tenant_id TEXT NOT NULL,
                    connection_id TEXT NOT NULL,
                    state_version BIGINT NOT NULL,
                    reason_code TEXT NOT NULL,
                    payload_hash TEXT NOT NULL,
                    observed_at TIMESTAMPTZ NOT NULL,
                    PRIMARY KEY (tenant_id, connection_id, state_version)
                )
                """
            )

    @staticmethod
    def _binding(row: Mapping[str, Any]) -> ConnectionBindingV1:
        return ConnectionBindingV1.from_dict(dict(row["payload_json"]))

    @staticmethod
    def _insert_event(connection: Any, binding: ConnectionBindingV1) -> None:
        connection.execute(
            """
            INSERT INTO connector_connection_events (
                tenant_id, connection_id, state_version, reason_code,
                payload_hash, observed_at
            ) VALUES (%s, %s, %s, %s, %s, %s)
            """,
            (
                binding.tenant_id,
                binding.connection_id,
                binding.state_version,
                binding.reason_code,
                binding.binding_hash,
                binding.updated_at,
            ),
        )

    def create(self, binding: ConnectionBindingV1) -> ConnectionBindingV1:
        with self.state_store._transaction() as connection:
            self.state_store._lock_keys(
                connection,
                f"connector-connection:{binding.tenant_id}:{binding.connection_id}",
            )
            if connection.execute(
                """
                SELECT 1 FROM connector_connection_bindings
                 WHERE tenant_id = %s AND connection_id = %s
                """,
                (binding.tenant_id, binding.connection_id),
            ).fetchone():
                raise ValueError("connector_connection.already_exists")
            connection.execute(
                """
                INSERT INTO connector_connection_bindings (
                    tenant_id, connection_id, state_version, status,
                    binding_hash, payload_json
                ) VALUES (%s, %s, %s, %s, %s, %s)
                """,
                (
                    binding.tenant_id,
                    binding.connection_id,
                    binding.state_version,
                    binding.status,
                    binding.binding_hash,
                    _jsonb(binding.to_dict()),
                ),
            )
            self._insert_event(connection, binding)
        return binding

    def get(
        self,
        *,
        tenant_id: str,
        connection_id: str,
    ) -> ConnectionBindingV1 | None:
        with self.state_store._transaction() as connection:
            row = connection.execute(
                """
                SELECT payload_json FROM connector_connection_bindings
                 WHERE tenant_id = %s AND connection_id = %s
                """,
                (
                    _connection_text(tenant_id, "tenant_id"),
                    _connection_text(connection_id, "connection_id"),
                ),
            ).fetchone()
        return self._binding(row) if row else None

    def get_by_binding_hash(
        self,
        *,
        tenant_id: str,
        binding_hash: str,
    ) -> ConnectionBindingV1:
        with self.state_store._transaction() as connection:
            rows = connection.execute(
                """
                SELECT payload_json FROM connector_connection_bindings
                 WHERE tenant_id = %s AND binding_hash = %s
                """,
                (
                    _connection_text(tenant_id, "tenant_id"),
                    _connection_text(binding_hash, "binding_hash"),
                ),
            ).fetchall()
        if not rows:
            raise ValueError("connector_connection.binding_hash_not_found")
        if len(rows) != 1:
            raise ValueError("connector_connection.binding_hash_ambiguous")
        return self._binding(rows[0])

    def resolve_external_authority_domain(
        self,
        *,
        tenant_id: str,
        connection_binding_hash: str,
    ) -> str:
        return self.get_by_binding_hash(
            tenant_id=tenant_id,
            binding_hash=connection_binding_hash,
        ).external_authority_domain_id

    def _replace(
        self,
        *,
        tenant_id: str,
        connection_id: str,
        expected_state_version: int,
        candidate_builder: Any,
    ) -> ConnectionBindingV1:
        tenant = _connection_text(tenant_id, "tenant_id")
        connection_key = _connection_text(connection_id, "connection_id")
        with self.state_store._transaction() as connection:
            self.state_store._lock_keys(
                connection,
                f"connector-connection:{tenant}:{connection_key}",
            )
            row = connection.execute(
                """
                SELECT * FROM connector_connection_bindings
                 WHERE tenant_id = %s AND connection_id = %s
                 FOR UPDATE
                """,
                (tenant, connection_key),
            ).fetchone()
            if not row:
                raise ValueError("connector_connection.not_found")
            current = self._binding(row)
            if current.state_version != int(expected_state_version):
                raise ValueError("connector_connection.state_version_conflict")
            candidate = candidate_builder(current)
            updated = connection.execute(
                """
                UPDATE connector_connection_bindings
                   SET state_version = %s, status = %s, binding_hash = %s,
                       payload_json = %s
                 WHERE tenant_id = %s AND connection_id = %s
                   AND state_version = %s
                 RETURNING payload_json
                """,
                (
                    candidate.state_version,
                    candidate.status,
                    candidate.binding_hash,
                    _jsonb(candidate.to_dict()),
                    tenant,
                    connection_key,
                    expected_state_version,
                ),
            ).fetchone()
            if not updated:
                raise ValueError("connector_connection.state_version_conflict")
            self._insert_event(connection, candidate)
        return candidate

    def set_status(
        self,
        *,
        tenant_id: str,
        connection_id: str,
        expected_state_version: int,
        status: str,
        reason_code: str,
        observed_at: str,
        scope_drift: bool | None = None,
    ) -> ConnectionBindingV1:
        normalized = _connection_text(status, "status")
        if normalized not in _CONNECTION_STATUSES:
            raise ValueError("connector_connection.status_invalid")

        def build(current: ConnectionBindingV1) -> ConnectionBindingV1:
            candidate = replace(
                current,
                status=normalized,
                scope_drift=(
                    current.scope_drift
                    if scope_drift is None
                    else bool(scope_drift)
                ),
                updated_at=_connection_iso(observed_at),
                state_version=current.state_version + 1,
                reason_code=_connection_text(reason_code, "reason_code"),
                binding_hash="",
            )
            return replace(
                candidate,
                binding_hash=sha256_payload(candidate._hash_payload()),
            )

        return self._replace(
            tenant_id=tenant_id,
            connection_id=connection_id,
            expected_state_version=expected_state_version,
            candidate_builder=build,
        )

    def update_scope_contract(
        self,
        *,
        tenant_id: str,
        connection_id: str,
        expected_state_version: int,
        required_scopes: tuple[str, ...],
        granted_scopes: tuple[str, ...],
        reason_code: str,
        observed_at: str,
    ) -> ConnectionBindingV1:
        required = _string_tuple(required_scopes, "required_scopes")
        granted = _string_tuple(granted_scopes, "granted_scopes")
        drift = set(required) != set(granted)

        def build(current: ConnectionBindingV1) -> ConnectionBindingV1:
            candidate = replace(
                current,
                required_scopes=required,
                granted_scopes=granted,
                status="quarantined" if drift else "ready",
                scope_drift=drift,
                updated_at=_connection_iso(observed_at),
                state_version=current.state_version + 1,
                reason_code=_connection_text(reason_code, "reason_code"),
                binding_hash="",
            )
            return replace(
                candidate,
                binding_hash=sha256_payload(candidate._hash_payload()),
            )

        return self._replace(
            tenant_id=tenant_id,
            connection_id=connection_id,
            expected_state_version=expected_state_version,
            candidate_builder=build,
        )


class PostgreSQLConnectorActionQualificationRegistry:
    def __init__(
        self,
        state_store: PostgreSQLActionStateStore,
        *,
        trusted_issuer_keys: Mapping[str, bytes],
        trusted_executor_keys: Mapping[str, bytes] | None = None,
        trusted_validator_keys: Mapping[str, bytes] | None = None,
        evidence_resolver: Any | None = None,
        activation_context_resolver: (
            Callable[
                [ConnectorActionQualificationV1],
                ConnectorQualificationActivationContextV1
                | Mapping[str, Any],
            ]
            | None
        ) = None,
    ) -> None:
        self.state_store = state_store
        self.trusted_issuer_keys = dict(trusted_issuer_keys)
        self.trusted_executor_keys = dict(trusted_executor_keys or {})
        self.trusted_validator_keys = dict(trusted_validator_keys or {})
        self.evidence_resolver = evidence_resolver
        self.activation_context_resolver = activation_context_resolver
        with state_store._transaction() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS
                    connector_action_qualification_revisions_v1 (
                    tenant_id TEXT NOT NULL,
                    environment_id TEXT NOT NULL,
                    connector_id TEXT NOT NULL,
                    action_type TEXT NOT NULL,
                    qualification_hash TEXT NOT NULL,
                    payload_json JSONB NOT NULL,
                    PRIMARY KEY (
                        tenant_id, environment_id, connector_id, action_type,
                        qualification_hash
                    )
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS
                    connector_action_qualification_active_v1 (
                    tenant_id TEXT NOT NULL,
                    environment_id TEXT NOT NULL,
                    connector_id TEXT NOT NULL,
                    action_type TEXT NOT NULL,
                    qualification_hash TEXT NOT NULL,
                    revoked_at TIMESTAMPTZ,
                    revocation_reason_code TEXT NOT NULL DEFAULT '',
                    PRIMARY KEY (
                        tenant_id, environment_id, connector_id, action_type
                    )
                )
                """
            )

    def _validate_external_evidence(
        self,
        record: ConnectorActionQualificationV1,
    ) -> None:
        if _TIERS.index(record.qualification_tier) < _TIERS.index(
            "external_sandbox"
        ):
            return
        if (
            self.evidence_resolver is None
            or self.activation_context_resolver is None
        ):
            raise ValueError(
                "connector_qualification.external_evidence_authority_required"
            )
        context = self.activation_context_resolver(record)
        if isinstance(context, Mapping):
            context = ConnectorQualificationActivationContextV1(**dict(context))
        if not isinstance(context, ConnectorQualificationActivationContextV1):
            raise ValueError(
                "connector_qualification.activation_context_invalid"
            )
        validate_external_qualification_evidence(
            record,
            evidence_resolver=self.evidence_resolver,
            activation_context=context,
            trusted_executor_keys=self.trusted_executor_keys,
            trusted_validator_keys=self.trusted_validator_keys,
        )

    def activate(
        self,
        record: ConnectorActionQualificationV1,
    ) -> ConnectorActionQualificationV1:
        key = self.trusted_issuer_keys.get(record.issuer_key_id)
        if key is None:
            raise ValueError("connector_qualification.issuer_not_trusted")
        record.verify_signature(key)
        self._validate_external_evidence(record)
        selector = (
            record.tenant_id,
            record.environment_id,
            record.profile.connector_id,
            record.profile.action_type,
        )
        with self.state_store._transaction() as connection:
            self.state_store._lock_keys(
                connection,
                "connector-qualification:" + ":".join(selector),
            )
            existing = connection.execute(
                """
                SELECT payload_json
                  FROM connector_action_qualification_revisions_v1
                 WHERE tenant_id = %s AND environment_id = %s
                   AND connector_id = %s AND action_type = %s
                   AND qualification_hash = %s
                """,
                (*selector, record.qualification_hash),
            ).fetchone()
            if existing:
                stored = ConnectorActionQualificationV1(
                    **dict(existing["payload_json"])
                )
                if stored != record:
                    raise ValueError(
                        "connector_qualification.revision_identity_drift"
                    )
            else:
                connection.execute(
                    """
                    INSERT INTO connector_action_qualification_revisions_v1 (
                        tenant_id, environment_id, connector_id, action_type,
                        qualification_hash, payload_json
                    ) VALUES (%s, %s, %s, %s, %s, %s)
                    """,
                    (*selector, record.qualification_hash, _jsonb(record.to_dict())),
                )
            connection.execute(
                """
                INSERT INTO connector_action_qualification_active_v1 (
                    tenant_id, environment_id, connector_id, action_type,
                    qualification_hash, revoked_at, revocation_reason_code
                ) VALUES (%s, %s, %s, %s, %s, NULL, '')
                ON CONFLICT (
                    tenant_id, environment_id, connector_id, action_type
                ) DO UPDATE SET
                    qualification_hash = EXCLUDED.qualification_hash,
                    revoked_at = NULL,
                    revocation_reason_code = ''
                """,
                (*selector, record.qualification_hash),
            )
        return record

    def revoke(
        self,
        *,
        tenant_id: str,
        environment_id: str,
        connector_id: str,
        action_type: str,
        reason_code: str,
        revoked_at: str,
    ) -> None:
        with self.state_store._transaction() as connection:
            updated = connection.execute(
                """
                UPDATE connector_action_qualification_active_v1
                   SET revoked_at = %s, revocation_reason_code = %s
                 WHERE tenant_id = %s AND environment_id = %s
                   AND connector_id = %s AND action_type = %s
                """,
                (
                    _qualification_iso(revoked_at),
                    _qualification_text(
                        reason_code,
                        "revocation_reason_code",
                    ),
                    _qualification_text(tenant_id, "tenant_id"),
                    _qualification_text(environment_id, "environment_id"),
                    _qualification_text(connector_id, "connector_id"),
                    _qualification_text(action_type, "action_type"),
                ),
            )
            if updated.rowcount != 1:
                raise KeyError(
                    "connector_qualification.qualification_not_found"
                )

    def resolve_required(
        self,
        *,
        tenant_id: str,
        environment_id: str,
        connector_id: str,
        action_type: str,
        connector_release_id: str,
        action_contract_hash: str,
        implementation_build_hash: str,
        external_authority_domain_id: str,
        connection_binding_hash: str,
        required_tier: str,
        now: datetime | None = None,
    ) -> ConnectorActionQualificationV1:
        selector = (
            _qualification_text(tenant_id, "tenant_id"),
            _qualification_text(environment_id, "environment_id"),
            _qualification_text(connector_id, "connector_id"),
            _qualification_text(action_type, "action_type"),
        )
        with self.state_store._transaction() as connection:
            row = connection.execute(
                """
                SELECT rev.payload_json, active.revoked_at,
                       active.revocation_reason_code
                  FROM connector_action_qualification_active_v1 active
                  JOIN connector_action_qualification_revisions_v1 rev
                    ON active.tenant_id = rev.tenant_id
                   AND active.environment_id = rev.environment_id
                   AND active.connector_id = rev.connector_id
                   AND active.action_type = rev.action_type
                   AND active.qualification_hash = rev.qualification_hash
                 WHERE active.tenant_id = %s
                   AND active.environment_id = %s
                   AND active.connector_id = %s
                   AND active.action_type = %s
                """,
                selector,
            ).fetchone()
        if not row:
            raise KeyError("connector_qualification.qualification_not_found")
        if row["revoked_at"] is not None:
            raise ValueError("connector_qualification.revoked")
        record = ConnectorActionQualificationV1(**dict(row["payload_json"]))
        key = self.trusted_issuer_keys.get(record.issuer_key_id)
        if key is None:
            raise ValueError("connector_qualification.issuer_not_trusted")
        record.verify_signature(key)
        self._validate_external_evidence(record)
        current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        if current < _utc(record.issued_at):
            raise ValueError("connector_qualification.not_yet_valid")
        if current >= _utc(record.expires_at):
            raise ValueError("connector_qualification.expired")
        tier = _qualification_text(required_tier, "required_tier")
        if tier not in _TIERS:
            raise ValueError("connector_qualification.required_tier_invalid")
        if _TIERS.index(record.qualification_tier) < _TIERS.index(tier):
            raise ValueError("connector_qualification.tier_insufficient")
        comparisons = {
            "connector_release_id": (
                record.profile.connector_release_id,
                connector_release_id,
            ),
            "action_contract_hash": (
                record.profile.action_contract_hash,
                action_contract_hash,
            ),
            "implementation_build_hash": (
                record.profile.implementation_build_hash,
                implementation_build_hash,
            ),
            "external_authority_domain_id": (
                record.external_authority_domain_id,
                external_authority_domain_id,
            ),
            "connection_binding_hash": (
                record.connection_binding_hash,
                connection_binding_hash,
            ),
        }
        mismatch = [
            name
            for name, values in comparisons.items()
            if str(values[0]) != str(values[1])
        ]
        if mismatch:
            raise ValueError(
                "connector_qualification.scope_mismatch:" + ",".join(mismatch)
            )
        return record

    def active_count(self) -> int:
        with self.state_store._transaction() as connection:
            row = connection.execute(
                """
                SELECT COUNT(*) AS count
                  FROM connector_action_qualification_active_v1
                 WHERE revoked_at IS NULL
                """
            ).fetchone()
        return int(row["count"])

    def list_current(
        self,
        *,
        tenant_id: str,
        environment_id: str,
        minimum_tier: str = "external_sandbox",
        now: datetime | None = None,
    ) -> tuple[ConnectorActionQualificationV1, ...]:
        """Return only live, currently valid qualifications for one scope."""
        expected_tier = _qualification_text(minimum_tier, "minimum_tier")
        if expected_tier not in _TIERS:
            raise ValueError("connector_qualification.required_tier_invalid")
        selector = (
            _qualification_text(tenant_id, "tenant_id"),
            _qualification_text(environment_id, "environment_id"),
        )
        with self.state_store._transaction() as connection:
            rows = connection.execute(
                """
                SELECT rev.payload_json
                  FROM connector_action_qualification_active_v1 active
                  JOIN connector_action_qualification_revisions_v1 rev
                    ON active.tenant_id = rev.tenant_id
                   AND active.environment_id = rev.environment_id
                   AND active.connector_id = rev.connector_id
                   AND active.action_type = rev.action_type
                   AND active.qualification_hash = rev.qualification_hash
                 WHERE active.tenant_id = %s AND active.environment_id = %s
                   AND active.revoked_at IS NULL
                 ORDER BY active.connector_id, active.action_type
                """,
                selector,
            ).fetchall()
        records = tuple(
            ConnectorActionQualificationV1(**dict(row["payload_json"]))
            for row in rows
        )
        return tuple(
            self.resolve_required(
                tenant_id=record.tenant_id,
                environment_id=record.environment_id,
                connector_id=record.profile.connector_id,
                action_type=record.profile.action_type,
                connector_release_id=record.profile.connector_release_id,
                action_contract_hash=record.profile.action_contract_hash,
                implementation_build_hash=record.profile.implementation_build_hash,
                external_authority_domain_id=record.external_authority_domain_id,
                connection_binding_hash=record.connection_binding_hash,
                required_tier=expected_tier,
                now=now,
            )
            for record in records
        )


__all__ = [
    "PostgreSQLConnectionBindingStore",
    "PostgreSQLConnectorActionQualificationRegistry",
]
