"""One-time connector dispatch capabilities and a local worker foundation.

The worker is deliberately subordinate to the canonical action membrane.  A
capability can only be issued for an EXECUTING action whose durable connector
attempt is DISPATCH_STARTED, and it is bound to the exact request, package,
connection, deployment, worker, action, attempt, effect, and readback plan.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping

from yuvin.kernel.action_proposal_intake_contracts import (
    canonical_json,
    sha256_payload,
)
from yuvin.kernel.connector_connections import CredentialLeaseV1
from yuvin.kernel.connector_connections import (
    ConnectionBindingV1,
    ConnectorCredentialBroker,
)
from yuvin.kernel.connector_definition_v2 import (
    CompiledConnectorDefinitionV2,
)


PREPARED_DISPATCH_GRANT_SCHEMA_VERSION = "yuvin.prepared_dispatch_grant.v1"
PREPARED_DISPATCH_GRANT_V2_SCHEMA_VERSION = "yuvin.prepared_dispatch_grant.v2"
DISPATCH_CAPABILITY_SCHEMA_VERSION = "yuvin.connector_dispatch_capability.v1"
WORKER_OBSERVATION_SCHEMA_VERSION = "yuvin.connector_worker_observation.v1"

_PROVIDER_IDEMPOTENCY_SEMANTICS = frozenset(
    {
        "PROVIDER_IDEMPOTENT",
        "PROVIDER_SCOPED_IDEMPOTENT",
        "NO_PROVIDER_IDEMPOTENCY",
    }
)
_UNSAFE_RETRY_CLASSES = frozenset(
    {
        "PROVIDER_IDEMPOTENT",
        "READBACK_BEFORE_RETRY",
        "NEVER_AUTOMATICALLY_RETRY",
        "SETTLEMENT_ONLY",
        "IRREVERSIBLE",
    }
)


def _utc(value: datetime | str) -> datetime:
    if isinstance(value, datetime):
        parsed = value
    else:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _iso(value: datetime | str) -> str:
    return _utc(value).isoformat().replace("+00:00", "Z")


def _required(value: Any, label: str) -> str:
    text = str(value or "").strip()
    if not text:
        raise ValueError(f"connector_worker.{label}_required")
    return text


def _b64encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _b64decode(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    try:
        return base64.urlsafe_b64decode(value + padding)
    except Exception as exc:
        raise ValueError("connector_worker.capability_decode_failed") from exc


def _strict_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("connector_worker.capability_duplicate_key")
        result[key] = value
    return result


@dataclass(frozen=True)
class PreparedDispatchGrantV1:
    tenant_id: str
    action_id: str
    attempt_id: str
    connector_id: str
    connector_release_id: str
    connector_bundle_hash: str
    action_contract_hash: str
    connection_id: str
    connection_binding_hash: str
    deployment_id: str
    worker_id: str
    operation_id: str
    effect_id: str
    idempotency_key: str
    request_hash: str
    readback_plan_id: str
    canonical_state: str
    attempt_status: str
    schema_version: str = PREPARED_DISPATCH_GRANT_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "action_id": self.action_id,
            "attempt_id": self.attempt_id,
            "connector_id": self.connector_id,
            "connector_release_id": self.connector_release_id,
            "connector_bundle_hash": self.connector_bundle_hash,
            "action_contract_hash": self.action_contract_hash,
            "connection_id": self.connection_id,
            "connection_binding_hash": self.connection_binding_hash,
            "deployment_id": self.deployment_id,
            "worker_id": self.worker_id,
            "operation_id": self.operation_id,
            "effect_id": self.effect_id,
            "idempotency_key": self.idempotency_key,
            "request_hash": self.request_hash,
            "readback_plan_id": self.readback_plan_id,
            "canonical_state": self.canonical_state,
            "attempt_status": self.attempt_status,
            "schema_version": self.schema_version,
        }

    def validate(self) -> None:
        for key, value in self.to_dict().items():
            _required(value, key)
        if self.schema_version != PREPARED_DISPATCH_GRANT_SCHEMA_VERSION:
            raise ValueError("connector_worker.grant_schema_version_mismatch")
        if self.canonical_state != "EXECUTING":
            raise ValueError("connector_worker.canonical_state_not_executing")
        if self.attempt_status != "DISPATCH_STARTED":
            raise ValueError("connector_worker.attempt_status_not_dispatch_started")
        for label in (
            "connector_bundle_hash",
            "action_contract_hash",
            "connection_binding_hash",
            "request_hash",
        ):
            if not str(getattr(self, label)).startswith("sha256:"):
                raise ValueError(f"connector_worker.{label}_invalid")


@dataclass(frozen=True)
class PreparedDispatchGrantV2:
    """Proof-carrying dispatch authority for one exact provider egress.

    V2 binds the existing connector/package/request identity to the current
    consequence owner, canonical state, authorization generation, database
    worker lease, deployment cluster generation, egress policy, credential
    policy, retry semantics, and source-readback profile.  A worker must
    re-resolve those durable facts immediately before consuming the one-time
    capability.
    """

    tenant_id: str
    action_id: str
    attempt_id: str
    connector_id: str
    connector_release_id: str
    connector_bundle_hash: str
    action_contract_hash: str
    connection_id: str
    connection_binding_hash: str
    deployment_id: str
    worker_id: str
    operation_id: str
    effect_id: str
    idempotency_key: str
    request_hash: str
    readback_plan_id: str
    canonical_state: str
    canonical_state_version: int
    attempt_status: str
    external_authority_domain_id: str
    consequence_ownership_epoch: int
    cluster_generation: int
    authorization_generation: int
    authorization_expires_at: str
    database_lease_epoch: int
    egress_policy_hash: str
    credential_broker_policy_hash: str
    provider_idempotency_semantics: str
    unsafe_retry_class: str
    source_readback_profile_hash: str
    environment_id: str
    connector_implementation_hash: str
    qualification_tier: str
    connector_qualification_hash: str
    consequence_profile_hash: str
    schema_version: str = PREPARED_DISPATCH_GRANT_V2_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "action_id": self.action_id,
            "attempt_id": self.attempt_id,
            "connector_id": self.connector_id,
            "connector_release_id": self.connector_release_id,
            "connector_bundle_hash": self.connector_bundle_hash,
            "action_contract_hash": self.action_contract_hash,
            "connection_id": self.connection_id,
            "connection_binding_hash": self.connection_binding_hash,
            "deployment_id": self.deployment_id,
            "worker_id": self.worker_id,
            "operation_id": self.operation_id,
            "effect_id": self.effect_id,
            "idempotency_key": self.idempotency_key,
            "request_hash": self.request_hash,
            "readback_plan_id": self.readback_plan_id,
            "canonical_state": self.canonical_state,
            "canonical_state_version": self.canonical_state_version,
            "attempt_status": self.attempt_status,
            "external_authority_domain_id": self.external_authority_domain_id,
            "consequence_ownership_epoch": self.consequence_ownership_epoch,
            "cluster_generation": self.cluster_generation,
            "authorization_generation": self.authorization_generation,
            "authorization_expires_at": self.authorization_expires_at,
            "database_lease_epoch": self.database_lease_epoch,
            "egress_policy_hash": self.egress_policy_hash,
            "credential_broker_policy_hash": self.credential_broker_policy_hash,
            "provider_idempotency_semantics": self.provider_idempotency_semantics,
            "unsafe_retry_class": self.unsafe_retry_class,
            "source_readback_profile_hash": self.source_readback_profile_hash,
            "environment_id": self.environment_id,
            "connector_implementation_hash": self.connector_implementation_hash,
            "qualification_tier": self.qualification_tier,
            "connector_qualification_hash": self.connector_qualification_hash,
            "consequence_profile_hash": self.consequence_profile_hash,
            "schema_version": self.schema_version,
        }

    def validate(self) -> None:
        for key, value in self.to_dict().items():
            if key in {
                "canonical_state_version",
                "consequence_ownership_epoch",
                "cluster_generation",
                "authorization_generation",
                "database_lease_epoch",
            }:
                if int(value) < 1:
                    raise ValueError(f"connector_worker.{key}_invalid")
                continue
            _required(value, key)
        if self.schema_version != PREPARED_DISPATCH_GRANT_V2_SCHEMA_VERSION:
            raise ValueError("connector_worker.grant_schema_version_mismatch")
        if self.canonical_state != "EXECUTING":
            raise ValueError("connector_worker.canonical_state_not_executing")
        if self.attempt_status != "DISPATCH_STARTED":
            raise ValueError("connector_worker.attempt_status_not_dispatch_started")
        _utc(self.authorization_expires_at)
        for label in (
            "connector_bundle_hash",
            "action_contract_hash",
            "connection_binding_hash",
            "request_hash",
            "egress_policy_hash",
            "credential_broker_policy_hash",
            "source_readback_profile_hash",
            "connector_implementation_hash",
            "connector_qualification_hash",
            "consequence_profile_hash",
        ):
            if not str(getattr(self, label)).startswith("sha256:"):
                raise ValueError(f"connector_worker.{label}_invalid")
        if self.provider_idempotency_semantics not in _PROVIDER_IDEMPOTENCY_SEMANTICS:
            raise ValueError("connector_worker.provider_idempotency_semantics_invalid")
        if self.unsafe_retry_class not in _UNSAFE_RETRY_CLASSES:
            raise ValueError("connector_worker.unsafe_retry_class_invalid")


@dataclass(frozen=True)
class DispatchCapabilityV1:
    capability_id: str
    nonce: str
    issuer: str
    issuer_key_id: str
    grant: PreparedDispatchGrantV1 | PreparedDispatchGrantV2
    issued_at: str
    expires_at: str
    signature: str
    schema_version: str = DISPATCH_CAPABILITY_SCHEMA_VERSION

    def unsigned_dict(self) -> dict[str, Any]:
        return {
            "capability_id": self.capability_id,
            "nonce": self.nonce,
            "issuer": self.issuer,
            "issuer_key_id": self.issuer_key_id,
            "grant": self.grant.to_dict(),
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "schema_version": self.schema_version,
        }

    def to_dict(self) -> dict[str, Any]:
        return {**self.unsigned_dict(), "signature": self.signature}


class DispatchCapabilityAuthority:
    def __init__(
        self,
        *,
        signing_key: bytes,
        issuer: str = "kernel:connector_dispatch",
        issuer_key_id: str = "local-evaluation-dispatch-key",
        max_ttl_seconds: int = 120,
    ) -> None:
        if not isinstance(signing_key, bytes) or len(signing_key) < 24:
            raise ValueError("connector_worker.signing_key_too_short")
        if max_ttl_seconds < 1 or max_ttl_seconds > 300:
            raise ValueError("connector_worker.max_ttl_invalid")
        self._key = signing_key
        self.issuer = _required(issuer, "issuer")
        self.issuer_key_id = _required(
            issuer_key_id,
            "issuer_key_id",
        )
        self.max_ttl_seconds = max_ttl_seconds

    def _sign(self, payload: Mapping[str, Any]) -> str:
        return _b64encode(
            hmac.new(
                self._key,
                canonical_json(payload).encode("utf-8"),
                hashlib.sha256,
            ).digest()
        )

    def issue(
        self,
        grant: PreparedDispatchGrantV1 | PreparedDispatchGrantV2,
        *,
        ttl_seconds: int,
        now: datetime,
    ) -> str:
        grant.validate()
        ttl = int(ttl_seconds)
        if ttl < 1 or ttl > self.max_ttl_seconds:
            raise ValueError("connector_worker.capability_ttl_invalid")
        issued = _utc(now)
        nonce = secrets.token_urlsafe(24)
        unsigned = {
            "capability_id": sha256_payload(
                {
                    "grant": grant.to_dict(),
                    "nonce": nonce,
                    "issued_at": _iso(issued),
                }
            ),
            "nonce": nonce,
            "issuer": self.issuer,
            "issuer_key_id": self.issuer_key_id,
            "grant": grant.to_dict(),
            "issued_at": _iso(issued),
            "expires_at": _iso(issued + timedelta(seconds=ttl)),
            "schema_version": DISPATCH_CAPABILITY_SCHEMA_VERSION,
        }
        payload = {**unsigned, "signature": self._sign(unsigned)}
        return _b64encode(canonical_json(payload).encode("utf-8"))

    def verify(
        self,
        token: str,
        *,
        expected_worker_id: str,
        expected_deployment_id: str,
        request_hash: str,
        now: datetime,
    ) -> DispatchCapabilityV1:
        try:
            payload = json.loads(
                _b64decode(_required(token, "capability_token")).decode("utf-8"),
                object_pairs_hook=_strict_object,
            )
        except ValueError:
            raise
        except Exception as exc:
            raise ValueError("connector_worker.capability_decode_failed") from exc
        if not isinstance(payload, dict):
            raise ValueError("connector_worker.capability_object_required")
        expected_keys = {
            "capability_id",
            "nonce",
            "issuer",
            "issuer_key_id",
            "grant",
            "issued_at",
            "expires_at",
            "schema_version",
            "signature",
        }
        if set(payload) != expected_keys:
            raise ValueError("connector_worker.capability_fields_invalid")
        if payload.get("schema_version") != DISPATCH_CAPABILITY_SCHEMA_VERSION:
            raise ValueError("connector_worker.capability_schema_version_mismatch")
        signature = _required(payload.get("signature"), "signature")
        unsigned = {key: value for key, value in payload.items() if key != "signature"}
        if not hmac.compare_digest(signature, self._sign(unsigned)):
            raise ValueError("connector_worker.capability_signature_invalid")
        grant_raw = payload.get("grant")
        if not isinstance(grant_raw, dict):
            raise ValueError("connector_worker.grant_object_required")
        grant_schema = str(grant_raw.get("schema_version") or "")
        grant_type = (
            PreparedDispatchGrantV2
            if grant_schema == PREPARED_DISPATCH_GRANT_V2_SCHEMA_VERSION
            else PreparedDispatchGrantV1
        )
        try:
            grant = grant_type(**grant_raw)
        except TypeError as exc:
            raise ValueError("connector_worker.grant_fields_invalid") from exc
        grant.validate()
        if payload.get("issuer") != self.issuer:
            raise ValueError("connector_worker.capability_issuer_invalid")
        if payload.get("issuer_key_id") != self.issuer_key_id:
            raise ValueError(
                "connector_worker.capability_issuer_key_mismatch"
            )
        current = _utc(now)
        if current < _utc(payload.get("issued_at")):
            raise ValueError("connector_worker.capability_not_yet_valid")
        if current >= _utc(payload.get("expires_at")):
            raise ValueError("connector_worker.capability_expired")
        if (
            isinstance(grant, PreparedDispatchGrantV2)
            and current >= _utc(grant.authorization_expires_at)
        ):
            raise ValueError("connector_worker.authorization_expired")
        if grant.worker_id != expected_worker_id:
            raise ValueError("connector_worker.capability_worker_mismatch")
        if grant.deployment_id != expected_deployment_id:
            raise ValueError("connector_worker.capability_deployment_mismatch")
        if grant.request_hash != request_hash:
            raise ValueError("connector_worker.capability_request_hash_mismatch")
        expected_id = sha256_payload(
            {
                "grant": grant.to_dict(),
                "nonce": payload.get("nonce"),
                "issued_at": payload.get("issued_at"),
            }
        )
        if payload.get("capability_id") != expected_id:
            raise ValueError("connector_worker.capability_id_mismatch")
        return DispatchCapabilityV1(
            capability_id=expected_id,
            nonce=_required(payload.get("nonce"), "nonce"),
            issuer=self.issuer,
            issuer_key_id=self.issuer_key_id,
            grant=grant,
            issued_at=_iso(payload.get("issued_at")),
            expires_at=_iso(payload.get("expires_at")),
            signature=signature,
        )


class SQLiteDispatchReplayStore:
    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS consumed_dispatch_capabilities (
                    nonce TEXT PRIMARY KEY,
                    capability_id TEXT NOT NULL UNIQUE,
                    tenant_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    attempt_id TEXT NOT NULL,
                    consumed_at TEXT NOT NULL
                )
                """
            )

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(str(self.path), timeout=30)
        try:
            connection.execute("BEGIN IMMEDIATE")
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def consume(self, capability: DispatchCapabilityV1, *, now: datetime) -> None:
        with self._connect() as connection:
            try:
                connection.execute(
                    """
                    INSERT INTO consumed_dispatch_capabilities
                    (nonce, capability_id, tenant_id, action_id, attempt_id, consumed_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        capability.nonce,
                        capability.capability_id,
                        capability.grant.tenant_id,
                        capability.grant.action_id,
                        capability.grant.attempt_id,
                        _iso(now),
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise ValueError("connector_worker.capability_replay") from exc


class PostgreSQLDispatchReplayStore:
    """Cluster-wide one-time capability consumption."""

    def __init__(self, state_store: Any) -> None:
        self.state_store = state_store
        with state_store._transaction() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS consumed_dispatch_capabilities (
                    nonce TEXT PRIMARY KEY,
                    capability_id TEXT NOT NULL UNIQUE,
                    tenant_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    attempt_id TEXT NOT NULL,
                    consumed_at TIMESTAMPTZ NOT NULL
                )
                """
            )

    def consume(self, capability: DispatchCapabilityV1, *, now: datetime) -> None:
        try:
            with self.state_store._transaction() as connection:
                connection.execute(
                    """
                    INSERT INTO consumed_dispatch_capabilities (
                        nonce, capability_id, tenant_id, action_id,
                        attempt_id, consumed_at
                    ) VALUES (%s, %s, %s, %s, %s, %s)
                    """,
                    (
                        capability.nonce,
                        capability.capability_id,
                        capability.grant.tenant_id,
                        capability.grant.action_id,
                        capability.grant.attempt_id,
                        _utc(now),
                    ),
                )
        except Exception as exc:
            unique_violation = getattr(
                getattr(exc, "diag", None),
                "sqlstate",
                "",
            ) == "23505" or getattr(exc, "sqlstate", "") == "23505"
            if unique_violation:
                raise ValueError("connector_worker.capability_replay") from exc
            raise


class GovernedConnectorAdapterRegistry:
    """App-owned mapping from qualified implementation identity to callable."""

    def __init__(self) -> None:
        self._adapters: dict[tuple[str, str, str], Any] = {}

    def register(
        self,
        *,
        connector_id: str,
        action_type: str,
        connector_implementation_hash: str,
        adapter: Any,
    ) -> Any:
        key = (
            _required(connector_id, "adapter_connector_id"),
            _required(action_type, "adapter_action_type"),
            _required(
                connector_implementation_hash,
                "adapter_implementation_hash",
            ),
        )
        if not key[2].startswith("sha256:"):
            raise ValueError(
                "connector_worker.adapter_implementation_hash_invalid"
            )
        if not callable(adapter):
            raise ValueError(
                "connector_worker.connector_adapter_not_callable"
            )
        existing = self._adapters.get(key)
        if existing is not None and existing is not adapter:
            raise ValueError(
                "connector_worker.connector_adapter_identity_drift"
            )
        self._adapters[key] = adapter
        return adapter

    def resolve(
        self,
        *,
        connector_id: str,
        action_type: str,
        connector_implementation_hash: str,
    ) -> Any:
        key = (
            _required(connector_id, "adapter_connector_id"),
            _required(action_type, "adapter_action_type"),
            _required(
                connector_implementation_hash,
                "adapter_implementation_hash",
            ),
        )
        adapter = self._adapters.get(key)
        if adapter is None:
            raise ValueError(
                "connector_worker.connector_adapter_not_registered"
            )
        return adapter

    @property
    def registration_count(self) -> int:
        return len(self._adapters)


class GovernedConnectorExecutorRegistry:
    """App-scoped identity registry for executor bridges.

    A caller cannot turn an arbitrary lambda into a production connector by
    copying a marker attribute. The exact bridge object must be registered in
    the app-owned service graph before the canonical kernel will accept it.
    """

    def __init__(self) -> None:
        self._executors: dict[int, Any] = {}

    def register(self, executor: Any) -> Any:
        if not callable(executor) or not bool(
            getattr(executor, "governed_dispatch_executor", False)
        ):
            raise ValueError("connector_worker.governed_executor_bridge_required")
        self._executors[id(executor)] = executor
        return executor

    def is_registered(self, executor: Any) -> bool:
        return self._executors.get(id(executor)) is executor

    @property
    def registration_count(self) -> int:
        return len(self._executors)


class SQLiteCanonicalDispatchStateValidator:
    """Resolve and revalidate the current local canonical dispatch fences."""

    def __init__(
        self,
        *,
        action_store: Any,
        authority_store: Any,
        connection_binding_store: Any,
        qualification_registry: Any | None = None,
        require_qualification: bool = False,
    ) -> None:
        self.action_store = action_store
        self.authority_store = authority_store
        self.connection_binding_store = connection_binding_store
        self.qualification_registry = qualification_registry
        self.require_qualification = bool(require_qualification)

    def resolve_grant_fences(
        self,
        context: Any,
        *,
        binding: ConnectionBindingV1,
    ) -> dict[str, Any]:
        snapshot = self._snapshot(
            tenant_id=str(getattr(context, "tenant_id", "")),
            action_id=str(getattr(context, "action_id", "")),
            attempt_id=str(getattr(context, "attempt_id", "")),
            effect_id=str(getattr(context, "effect_id", "")),
        )
        lease = self._lease(
            tenant_id=binding.tenant_id,
            action_id=str(getattr(context, "action_id", "")),
        )
        if self.require_qualification:
            self._require_qualified_authorization_lease(lease)
        self._validate_snapshot_identity(
            snapshot,
            tenant_id=binding.tenant_id,
            action_id=str(getattr(context, "action_id", "")),
            attempt_id=str(getattr(context, "attempt_id", "")),
            connector_id=binding.connector_id,
            connector_release_id=binding.connector_release_id,
            connection_binding_hash=binding.binding_hash,
            external_authority_domain_id=(
                binding.external_authority_domain_id
            ),
            operation_id=str(getattr(context, "operation_id", "")),
            effect_id=str(getattr(context, "effect_id", "")),
            request_hash=str(getattr(context, "request_hash", "")),
            readback_plan_id=str(getattr(context, "readback_plan_id", "")),
            canonical_state_version=int(
                getattr(context, "canonical_state_version", 0) or 0
            ),
            consequence_ownership_epoch=int(
                getattr(context, "consequence_ownership_epoch", 0) or 0
            ),
            cluster_generation=int(
                getattr(context, "cluster_generation", 0) or 0
            ),
            database_lease_epoch=int(
                getattr(context, "database_lease_epoch", 0) or 0
            ),
            lease=lease,
        )
        current_binding = self._binding(
            tenant_id=binding.tenant_id,
            connection_id=binding.connection_id,
        )
        if current_binding.binding_hash != binding.binding_hash:
            raise ValueError("connector_worker.connection_binding_stale")
        return {
            "canonical_state_version": int(
                snapshot["record"]["state_version"]
            ),
            "external_authority_domain_id": (
                current_binding.external_authority_domain_id
            ),
            "consequence_ownership_epoch": int(
                snapshot["ownership"]["consequence_ownership_epoch"]
            ),
            "cluster_generation": int(snapshot["cluster_generation"]),
            "authorization_generation": int(lease.authorization_generation),
            "authorization_expires_at": lease.expires_at,
            "database_lease_epoch": int(
                snapshot["attempt"]["dispatch_lease_epoch"]
            ),
        }

    def validate_current_dispatch(
        self,
        grant: PreparedDispatchGrantV2,
        *,
        now: datetime,
    ) -> None:
        grant.validate()
        snapshot = self._snapshot(
            tenant_id=grant.tenant_id,
            action_id=grant.action_id,
            attempt_id=grant.attempt_id,
            effect_id=grant.effect_id,
        )
        lease = self._lease(
            tenant_id=grant.tenant_id,
            action_id=grant.action_id,
        )
        if self.require_qualification:
            self._require_qualified_authorization_lease(lease)
        self._validate_snapshot_identity(
            snapshot,
            tenant_id=grant.tenant_id,
            action_id=grant.action_id,
            attempt_id=grant.attempt_id,
            connector_id=grant.connector_id,
            connector_release_id=grant.connector_release_id,
            connection_binding_hash=grant.connection_binding_hash,
            external_authority_domain_id=(
                grant.external_authority_domain_id
            ),
            operation_id=grant.operation_id,
            effect_id=grant.effect_id,
            request_hash=grant.request_hash,
            readback_plan_id=grant.readback_plan_id,
            canonical_state_version=grant.canonical_state_version,
            consequence_ownership_epoch=grant.consequence_ownership_epoch,
            cluster_generation=grant.cluster_generation,
            database_lease_epoch=grant.database_lease_epoch,
            lease=lease,
        )
        binding = self._binding(
            tenant_id=grant.tenant_id,
            connection_id=grant.connection_id,
        )
        comparisons = {
            "connector_id": (binding.connector_id, grant.connector_id),
            "connector_release_id": (
                binding.connector_release_id,
                grant.connector_release_id,
            ),
            "connection_binding_hash": (
                binding.binding_hash,
                grant.connection_binding_hash,
            ),
            "external_authority_domain_id": (
                binding.external_authority_domain_id,
                grant.external_authority_domain_id,
            ),
            "authorization_generation": (
                int(lease.authorization_generation),
                grant.authorization_generation,
            ),
            "authorization_expires_at": (
                lease.expires_at,
                grant.authorization_expires_at,
            ),
        }
        mismatch = [name for name, values in comparisons.items() if values[0] != values[1]]
        if mismatch:
            raise ValueError(
                "connector_worker.current_dispatch_binding_mismatch:"
                + ",".join(mismatch)
            )
        if self.require_qualification:
            lease_qualification_comparisons = {
                "external_authority_domain_id": (
                    lease.external_authority_domain_id,
                    grant.external_authority_domain_id,
                ),
                "connector_qualification_hash": (
                    lease.connector_qualification_hash,
                    grant.connector_qualification_hash,
                ),
                "consequence_profile_hash": (
                    lease.consequence_profile_hash,
                    grant.consequence_profile_hash,
                ),
                "required_qualification_tier": (
                    lease.required_qualification_tier,
                    grant.qualification_tier,
                ),
                "connector_implementation_hash": (
                    lease.connector_implementation_hash,
                    grant.connector_implementation_hash,
                ),
            }
            lease_qualification_mismatch = [
                name
                for name, values in lease_qualification_comparisons.items()
                if values[0] != values[1]
            ]
            if lease_qualification_mismatch:
                raise ValueError(
                    "connector_worker.authorization_qualification_mismatch:"
                    + ",".join(lease_qualification_mismatch)
                )
        database_now = _utc(snapshot["database_now"])
        if database_now >= _utc(lease.expires_at):
            raise ValueError("connector_worker.authorization_expired")
        resolve_qualification = getattr(
            self.qualification_registry,
            "resolve_required",
            None,
        )
        if self.require_qualification and not callable(resolve_qualification):
            raise ValueError(
                "connector_worker.action_qualification_resolver_required"
            )
        if callable(resolve_qualification):
            qualification = resolve_qualification(
                tenant_id=grant.tenant_id,
                environment_id=grant.environment_id,
                connector_id=grant.connector_id,
                action_type=grant.operation_id,
                connector_release_id=grant.connector_release_id,
                action_contract_hash=grant.action_contract_hash,
                implementation_build_hash=(
                    grant.connector_implementation_hash
                ),
                external_authority_domain_id=(
                    grant.external_authority_domain_id
                ),
                connection_binding_hash=grant.connection_binding_hash,
                required_tier=grant.qualification_tier,
                now=database_now,
            )
            qualification_comparisons = {
                "connector_qualification_hash": (
                    qualification.qualification_hash,
                    grant.connector_qualification_hash,
                ),
                "consequence_profile_hash": (
                    qualification.profile.content_hash,
                    grant.consequence_profile_hash,
                ),
                "egress_policy_hash": (
                    qualification.profile.egress_policy_hash,
                    grant.egress_policy_hash,
                ),
                "credential_broker_policy_hash": (
                    qualification.profile.credential_broker_policy_hash,
                    grant.credential_broker_policy_hash,
                ),
                "source_readback_profile_hash": (
                    qualification.profile.source_readback_profile_hash,
                    grant.source_readback_profile_hash,
                ),
                "provider_idempotency_semantics": (
                    qualification.profile.provider_idempotency_semantics,
                    grant.provider_idempotency_semantics,
                ),
                "unsafe_retry_class": (
                    qualification.profile.unsafe_retry_class,
                    grant.unsafe_retry_class,
                ),
            }
            qualification_mismatch = [
                name
                for name, values in qualification_comparisons.items()
                if values[0] != values[1]
            ]
            if qualification_mismatch:
                raise ValueError(
                    "connector_worker.current_qualification_mismatch:"
                    + ",".join(qualification_mismatch)
                )

    def _snapshot(self, **identity: str) -> dict[str, Any]:
        resolve = getattr(
            self.action_store,
            "current_dispatch_snapshot_v2",
            None,
        )
        if not callable(resolve):
            raise ValueError(
                "connector_worker.canonical_dispatch_snapshot_required"
            )
        return dict(resolve(**identity))

    def _lease(self, *, tenant_id: str, action_id: str) -> Any:
        lease = self.authority_store.current_authorization_lease(
            tenant_id,
            action_id,
        )
        if lease is None:
            raise ValueError("connector_worker.authorization_lease_missing")
        return lease

    def _binding(self, *, tenant_id: str, connection_id: str) -> ConnectionBindingV1:
        binding = self.connection_binding_store.get(
            tenant_id=tenant_id,
            connection_id=connection_id,
        )
        if binding is None:
            raise ValueError("connector_worker.connection_binding_missing")
        if binding.status != "ready" or binding.scope_drift:
            raise ValueError("connector_worker.connection_binding_not_ready")
        return binding

    @staticmethod
    def _require_qualified_authorization_lease(lease: Any) -> None:
        missing = [
            name
            for name in (
                "external_authority_domain_id",
                "connector_qualification_hash",
                "consequence_profile_hash",
                "required_qualification_tier",
                "connector_implementation_hash",
            )
            if not str(getattr(lease, name, "") or "").strip()
        ]
        if missing:
            raise ValueError(
                "connector_worker.authorization_qualification_missing:"
                + ",".join(missing)
            )

    @staticmethod
    def _validate_snapshot_identity(
        snapshot: Mapping[str, Any],
        *,
        tenant_id: str,
        action_id: str,
        attempt_id: str,
        connector_id: str,
        connector_release_id: str,
        connection_binding_hash: str,
        external_authority_domain_id: str,
        operation_id: str,
        effect_id: str,
        request_hash: str,
        readback_plan_id: str,
        canonical_state_version: int,
        consequence_ownership_epoch: int,
        cluster_generation: int,
        database_lease_epoch: int,
        lease: Any,
    ) -> None:
        record = dict(snapshot.get("record") or {})
        attempt = dict(snapshot.get("attempt") or {})
        ownership = dict(snapshot.get("ownership") or {})
        reconciliation_barrier = dict(
            snapshot.get("reconciliation_barrier") or {}
        )
        if reconciliation_barrier.get("status") == "OPEN":
            raise ValueError(
                "connector_worker.reality_reconciliation_barrier_open"
            )
        if record.get("state") != "EXECUTING":
            raise ValueError("connector_worker.canonical_state_not_executing")
        if attempt.get("dispatch_status") != "DISPATCH_STARTED":
            raise ValueError(
                "connector_worker.attempt_status_not_dispatch_started"
            )
        comparisons = {
            "tenant_id": (attempt.get("tenant_id"), tenant_id),
            "action_id": (attempt.get("action_id"), action_id),
            "attempt_id": (attempt.get("attempt_id"), attempt_id),
            "connector_id": (attempt.get("connector_id"), connector_id),
            "operation_id": (attempt.get("operation_id"), operation_id),
            "effect_id": (attempt.get("effect_id"), effect_id),
            "request_hash": (attempt.get("request_hash"), request_hash),
            "readback_plan_id": (
                attempt.get("readback_plan_id"),
                readback_plan_id,
            ),
            "canonical_state_version": (
                int(record.get("state_version") or 0),
                canonical_state_version,
            ),
            "consequence_ownership_epoch": (
                int(
                    ownership.get("consequence_ownership_epoch")
                    or 0
                ),
                consequence_ownership_epoch,
            ),
            "attempt_ownership_epoch": (
                int(attempt.get("consequence_ownership_epoch") or 0),
                consequence_ownership_epoch,
            ),
            "cluster_generation": (
                int(snapshot.get("cluster_generation") or 0),
                cluster_generation,
            ),
            "attempt_cluster_generation": (
                int(attempt.get("cluster_generation") or 0),
                cluster_generation,
            ),
            "database_lease_epoch": (
                int(attempt.get("dispatch_lease_epoch") or 0),
                database_lease_epoch,
            ),
            "ownership_action_id": (
                ownership.get("action_id"),
                action_id,
            ),
            "external_authority_domain_id": (
                ownership.get("external_authority_domain_id"),
                external_authority_domain_id,
            ),
            "lease_effect_id": (lease.effect_id, effect_id),
            "lease_connector_id": (lease.connector_id, connector_id),
            "lease_connector_release_id": (
                lease.connector_release_id,
                connector_release_id,
            ),
            "lease_connection_binding_hash": (
                lease.connection_binding_hash,
                connection_binding_hash,
            ),
        }
        mismatch = [
            name
            for name, values in comparisons.items()
            if values[0] != values[1]
        ]
        if mismatch:
            raise ValueError(
                "connector_worker.current_dispatch_state_mismatch:"
                + ",".join(mismatch)
            )
        if any(
            value < 1
            for value in (
                canonical_state_version,
                consequence_ownership_epoch,
                cluster_generation,
                database_lease_epoch,
            )
        ):
            raise ValueError("connector_worker.current_dispatch_epoch_invalid")


class LocalConnectorWorker:
    """In-process reference worker; its interface is process-boundary ready."""

    def __init__(
        self,
        *,
        worker_id: str,
        deployment_id: str,
        authority: DispatchCapabilityAuthority,
        replay_store: SQLiteDispatchReplayStore,
        adapters: Mapping[
            tuple[str, str], Callable[[Mapping[str, Any], Mapping[str, str]], Any]
        ],
        dispatch_state_validator: Any | None = None,
        require_v2_grants: bool = False,
    ) -> None:
        self.worker_id = _required(worker_id, "worker_id")
        self.deployment_id = _required(deployment_id, "deployment_id")
        self.authority = authority
        self.replay_store = replay_store
        self.adapters = dict(adapters)
        self.dispatch_state_validator = dispatch_state_validator
        self.require_v2_grants = bool(require_v2_grants)

    def dispatch(
        self,
        *,
        token: str,
        request: Mapping[str, Any],
        credential_lease: CredentialLeaseV1,
        now: datetime,
    ) -> dict[str, Any]:
        if not isinstance(request, Mapping):
            raise ValueError("connector_worker.request_mapping_required")
        request_payload = json.loads(canonical_json(request))
        request_hash = sha256_payload(request_payload)
        capability = self.authority.verify(
            token,
            expected_worker_id=self.worker_id,
            expected_deployment_id=self.deployment_id,
            request_hash=request_hash,
            now=now,
        )
        grant = capability.grant
        if self.require_v2_grants and not isinstance(grant, PreparedDispatchGrantV2):
            raise ValueError("connector_worker.prepared_dispatch_grant_v2_required")
        if isinstance(grant, PreparedDispatchGrantV2):
            validator = getattr(
                self.dispatch_state_validator,
                "validate_current_dispatch",
                None,
            )
            if not callable(validator):
                raise ValueError(
                    "connector_worker.current_dispatch_state_validator_required"
                )
            # This is deliberately the last durable-authority read before
            # credentials, replay consumption, and provider egress.
            validator(grant, now=now)
        self._validate_lease(credential_lease, grant)
        credentials = credential_lease.resolve_for_worker(
            worker_id=self.worker_id,
            action_id=grant.action_id,
            attempt_id=grant.attempt_id,
            now=now,
        )
        adapter = self.adapters.get((grant.connector_id, grant.operation_id))
        if adapter is None:
            raise ValueError("connector_worker.adapter_not_registered")

        # The replay claim is the final step before the provider-call boundary.
        self.replay_store.consume(capability, now=now)
        try:
            response = adapter(request_payload, credentials)
        except Exception as exc:
            return {
                "status": "exception_after_dispatch",
                "tenant_id": grant.tenant_id,
                "action_id": grant.action_id,
                "attempt_id": grant.attempt_id,
                "effect_id": grant.effect_id,
                "provider_call_count": 1,
                "effect_may_have_occurred": True,
                "error_type": type(exc).__name__,
                "error_hash": sha256_payload(
                    {"type": type(exc).__name__, "message": str(exc)}
                ),
                "schema_version": WORKER_OBSERVATION_SCHEMA_VERSION,
            }
        return {
            "status": "response_observed",
            "tenant_id": grant.tenant_id,
            "action_id": grant.action_id,
            "attempt_id": grant.attempt_id,
            "effect_id": grant.effect_id,
            "provider_call_count": 1,
            "effect_may_have_occurred": True,
            "response_hash": sha256_payload(response),
            "response_type": type(response).__name__,
            "readback_required": True,
            "readback_plan_id": grant.readback_plan_id,
            "schema_version": WORKER_OBSERVATION_SCHEMA_VERSION,
        }

    def _validate_lease(
        self,
        lease: CredentialLeaseV1,
        grant: PreparedDispatchGrantV1 | PreparedDispatchGrantV2,
    ) -> None:
        comparisons = {
            "tenant_id": (lease.tenant_id, grant.tenant_id),
            "connection_id": (lease.connection_id, grant.connection_id),
            "connector_id": (lease.connector_id, grant.connector_id),
            "connector_release_id": (
                lease.connector_release_id,
                grant.connector_release_id,
            ),
            "connection_binding_hash": (
                lease.binding_hash,
                grant.connection_binding_hash,
            ),
            "deployment_id": (lease.deployment_id, grant.deployment_id),
            "worker_id": (lease.worker_id, grant.worker_id),
            "action_id": (lease.action_id, grant.action_id),
            "attempt_id": (lease.attempt_id, grant.attempt_id),
        }
        mismatch = [key for key, pair in comparisons.items() if pair[0] != pair[1]]
        if mismatch:
            raise ValueError(
                "connector_worker.credential_lease_binding_mismatch:"
                + ",".join(mismatch)
            )


class CanonicalWorkerExecutorBridge:
    """Callable registered as the canonical membrane's executor.

    The membrane calls this only after atomically entering EXECUTING and
    DISPATCH_STARTED. The bridge then derives, signs, leases, and consumes the
    narrow worker capability for that exact durable attempt.  A deployment may
    opt into ``use_context_dispatch_request`` only through the canonical action
    flow: its request is hash-checked against the prepared attempt before a
    capability or provider call is made.
    """

    governed_dispatch_executor = True

    def __init__(
        self,
        *,
        compiled: CompiledConnectorDefinitionV2,
        action_type: str,
        binding: ConnectionBindingV1,
        credential_broker: ConnectorCredentialBroker,
        capability_authority: DispatchCapabilityAuthority,
        worker: LocalConnectorWorker,
        request: Mapping[str, Any] | None,
        required_secret_names: tuple[str, ...],
        required_scopes: tuple[str, ...],
        target_resource: str,
        dispatch_state_validator: SQLiteCanonicalDispatchStateValidator | None = None,
        egress_policy_hash: str = "",
        credential_broker_policy_hash: str = "",
        provider_idempotency_semantics: str = "",
        unsafe_retry_class: str = "",
        source_readback_profile_hash: str = "",
        qualification: Any | None = None,
        capability_ttl_seconds: int = 60,
        credential_ttl_seconds: int = 120,
        clock: Callable[[], datetime] | None = None,
        use_context_dispatch_request: bool = False,
    ) -> None:
        self.compiled = compiled
        self.action_type = _required(action_type, "action_type")
        if self.action_type not in compiled.action_contract_map:
            raise ValueError("connector_worker.action_contract_missing")
        self.binding = binding
        self.credential_broker = credential_broker
        self.capability_authority = capability_authority
        self.worker = worker
        self.use_context_dispatch_request = bool(use_context_dispatch_request)
        if request is None:
            if not self.use_context_dispatch_request:
                raise ValueError("connector_worker.request_required")
            self.request: dict[str, Any] | None = None
        else:
            if not isinstance(request, Mapping):
                raise ValueError("connector_worker.request_mapping_required")
            if self.use_context_dispatch_request:
                raise ValueError("connector_worker.static_and_context_request_conflict")
            self.request = json.loads(canonical_json(request))
        self.required_secret_names = tuple(required_secret_names)
        self.required_scopes = tuple(required_scopes)
        self.target_resource = _required(target_resource, "target_resource")
        self.dispatch_state_validator = dispatch_state_validator
        self.egress_policy_hash = str(egress_policy_hash or "").strip()
        self.credential_broker_policy_hash = str(
            credential_broker_policy_hash or ""
        ).strip()
        self.provider_idempotency_semantics = str(
            provider_idempotency_semantics or ""
        ).strip()
        self.unsafe_retry_class = str(unsafe_retry_class or "").strip()
        self.source_readback_profile_hash = str(
            source_readback_profile_hash or ""
        ).strip()
        self.qualification = qualification
        if self.dispatch_state_validator is not None:
            if self.qualification is None:
                raise ValueError(
                    "connector_worker.action_qualification_required"
                )
            for label, value in (
                ("egress_policy_hash", self.egress_policy_hash),
                (
                    "source_readback_profile_hash",
                    self.source_readback_profile_hash,
                ),
            ):
                if not value.startswith("sha256:"):
                    raise ValueError(f"connector_worker.{label}_invalid")
            actual_broker_policy_hash = sha256_payload(
                {
                    "broker_type": type(self.credential_broker).__name__,
                    "max_lease_seconds": int(
                        getattr(
                            self.credential_broker,
                            "max_lease_seconds",
                            0,
                        )
                    ),
                }
            )
            if not self.credential_broker_policy_hash:
                self.credential_broker_policy_hash = actual_broker_policy_hash
            elif (
                self.credential_broker_policy_hash
                != actual_broker_policy_hash
            ):
                raise ValueError(
                    "connector_worker.credential_broker_policy_hash_mismatch"
                )
            if self.provider_idempotency_semantics not in _PROVIDER_IDEMPOTENCY_SEMANTICS:
                raise ValueError(
                    "connector_worker.provider_idempotency_semantics_invalid"
                )
            if self.unsafe_retry_class not in _UNSAFE_RETRY_CLASSES:
                raise ValueError("connector_worker.unsafe_retry_class_invalid")
        self.capability_ttl_seconds = capability_ttl_seconds
        self.credential_ttl_seconds = credential_ttl_seconds
        self.clock = clock or (lambda: datetime.now(timezone.utc))

    def __call__(self, context: Any) -> Mapping[str, Any]:
        request = self._request_for_context(context)
        dispatch_status = getattr(context, "dispatch_status", "")
        status_value = getattr(dispatch_status, "value", dispatch_status)
        if status_value != "DISPATCH_STARTED":
            raise ValueError("connector_worker.attempt_status_not_dispatch_started")
        comparisons = {
            "tenant_id": (
                str(getattr(context, "tenant_id", "")),
                self.binding.tenant_id,
            ),
            "connector_id": (
                str(getattr(context, "connector_id", "")),
                self.compiled.definition.connector_id,
            ),
            "operation_id": (
                str(getattr(context, "operation_id", "")),
                self.action_type,
            ),
            "request_hash": (
                str(getattr(context, "request_hash", "")),
                sha256_payload(request),
            ),
        }
        mismatch = [key for key, values in comparisons.items() if values[0] != values[1]]
        if mismatch:
            raise ValueError(
                "connector_worker.membrane_context_mismatch:" + ",".join(mismatch)
            )
        now = _utc(self.clock())
        contract = self.compiled.action_contract_map[self.action_type]
        common_grant = {
            "tenant_id": self.binding.tenant_id,
            "action_id": _required(
                getattr(context, "action_id", ""),
                "action_id",
            ),
            "attempt_id": _required(
                getattr(context, "attempt_id", ""),
                "attempt_id",
            ),
            "connector_id": self.compiled.definition.connector_id,
            "connector_release_id": self.compiled.definition.connector_release_id,
            "connector_bundle_hash": self.compiled.bundle.content_hash,
            "action_contract_hash": contract.contract_hash,
            "connection_id": self.binding.connection_id,
            "connection_binding_hash": self.binding.binding_hash,
            "deployment_id": self.worker.deployment_id,
            "worker_id": self.worker.worker_id,
            "operation_id": self.action_type,
            "effect_id": _required(
                getattr(context, "effect_id", ""),
                "effect_id",
            ),
            "idempotency_key": _required(
                getattr(context, "idempotency_key", ""),
                "idempotency_key",
            ),
            "request_hash": sha256_payload(request),
            "readback_plan_id": _required(
                getattr(context, "readback_plan_id", ""),
                "readback_plan_id",
            ),
            "canonical_state": "EXECUTING",
            "attempt_status": "DISPATCH_STARTED",
        }
        if self.dispatch_state_validator is None:
            grant: PreparedDispatchGrantV1 | PreparedDispatchGrantV2 = (
                PreparedDispatchGrantV1(**common_grant)
            )
        else:
            fences = self.dispatch_state_validator.resolve_grant_fences(
                context,
                binding=self.binding,
            )
            grant = PreparedDispatchGrantV2(
                **common_grant,
                **fences,
                egress_policy_hash=self.egress_policy_hash,
                credential_broker_policy_hash=self.credential_broker_policy_hash,
                provider_idempotency_semantics=self.provider_idempotency_semantics,
                unsafe_retry_class=self.unsafe_retry_class,
                source_readback_profile_hash=self.source_readback_profile_hash,
                environment_id=_required(
                    getattr(self.qualification, "environment_id", ""),
                    "qualification_environment_id",
                ),
                connector_implementation_hash=contract.connector_implementation_hash,
                qualification_tier=_required(
                    getattr(self.qualification, "qualification_tier", ""),
                    "qualification_tier",
                ),
                connector_qualification_hash=_required(
                    getattr(self.qualification, "qualification_hash", ""),
                    "connector_qualification_hash",
                ),
                consequence_profile_hash=_required(
                    getattr(
                        getattr(self.qualification, "profile", None),
                        "content_hash",
                        "",
                    ),
                    "consequence_profile_hash",
                ),
            )
        token = self.capability_authority.issue(
            grant,
            ttl_seconds=self.capability_ttl_seconds,
            now=now,
        )
        lease = self.credential_broker.issue_lease(
            tenant_id=self.binding.tenant_id,
            connection_id=self.binding.connection_id,
            connector_id=self.binding.connector_id,
            connector_release_id=self.binding.connector_release_id,
            deployment_id=self.worker.deployment_id,
            worker_id=self.worker.worker_id,
            action_id=grant.action_id,
            attempt_id=grant.attempt_id,
            required_secret_names=self.required_secret_names,
            required_scopes=self.required_scopes,
            target_resource=self.target_resource,
            ttl_seconds=self.credential_ttl_seconds,
            now=now,
        )
        return self.worker.dispatch(
            token=token,
            request=request,
            credential_lease=lease,
            now=now,
        )

    def _request_for_context(self, context: Any) -> dict[str, Any]:
        if not self.use_context_dispatch_request:
            if self.request is None:
                raise ValueError("connector_worker.request_required")
            return dict(self.request)
        candidate = getattr(context, "dispatch_request", None)
        if not isinstance(candidate, Mapping):
            raise ValueError("connector_worker.canonical_dispatch_request_required")
        request = json.loads(canonical_json(dict(candidate)))
        if sha256_payload(request) != str(getattr(context, "request_hash", "")):
            raise ValueError("connector_worker.canonical_dispatch_request_hash_mismatch")
        return request


__all__ = [
    "DISPATCH_CAPABILITY_SCHEMA_VERSION",
    "PREPARED_DISPATCH_GRANT_SCHEMA_VERSION",
    "PREPARED_DISPATCH_GRANT_V2_SCHEMA_VERSION",
    "WORKER_OBSERVATION_SCHEMA_VERSION",
    "DispatchCapabilityAuthority",
    "DispatchCapabilityV1",
    "GovernedConnectorAdapterRegistry",
    "GovernedConnectorExecutorRegistry",
    "CanonicalWorkerExecutorBridge",
    "LocalConnectorWorker",
    "PreparedDispatchGrantV1",
    "PreparedDispatchGrantV2",
    "PostgreSQLDispatchReplayStore",
    "SQLiteCanonicalDispatchStateValidator",
    "SQLiteDispatchReplayStore",
]
