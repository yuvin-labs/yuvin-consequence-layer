"""Tenant-bound connector connections and short-lived credential leases.

Raw credential values are owned by secret providers. Connection rows, public
objects, receipts, and hashes contain references and redacted metadata only.
"""
from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator, Mapping, Protocol

from yuvin.kernel.security.local_secret_storage import protect_secret, unprotect_secret
from yuvin.kernel.action_proposal_intake_contracts import (
    canonical_json,
    sha256_payload,
)


CONNECTION_BINDING_SCHEMA_VERSION = "yuvin.connection_binding.v1"
CONNECTOR_SECRET_REF_SCHEMA_VERSION = "yuvin.connector_secret_ref.v1"
CREDENTIAL_LEASE_SCHEMA_VERSION = "yuvin.connector_credential_lease.v1"
_READY_STATUS = "ready"
_CONNECTION_STATUSES = frozenset(
    {"pending", "ready", "degraded", "expired", "revoked", "quarantined"}
)
_SENSITIVE_KEY_FRAGMENTS = (
    "secret",
    "password",
    "access_token",
    "refresh_token",
    "api_key",
    "private_key",
    "credential_value",
)


def _text(value: Any, label: str) -> str:
    text = str(value or "").strip()
    if not text:
        raise ValueError(f"connector_connection.{label}_required")
    return text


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


def _string_tuple(values: Any, label: str) -> tuple[str, ...]:
    if not isinstance(values, (tuple, list)):
        raise ValueError(f"connector_connection.{label}_list_required")
    normalized = tuple(_text(item, f"{label}.item") for item in values)
    if len(normalized) != len(set(normalized)):
        raise ValueError(f"connector_connection.{label}_duplicate")
    return normalized


def _safe_mapping(value: Mapping[str, Any], label: str) -> dict[str, str]:
    if not isinstance(value, Mapping):
        raise ValueError(f"connector_connection.{label}_mapping_required")
    normalized: dict[str, str] = {}
    for key, item in value.items():
        key_text = _text(key, f"{label}.key")
        skeleton = key_text.casefold().replace("-", "_")
        if any(fragment in skeleton for fragment in _SENSITIVE_KEY_FRAGMENTS):
            raise ValueError(f"connector_connection.{label}_contains_secret_field")
        normalized[key_text] = _text(item, f"{label}.{key_text}")
    return dict(sorted(normalized.items()))


@dataclass(frozen=True)
class ConnectorSecretRefV1:
    tenant_id: str
    connection_id: str
    provider: str
    name: str
    version: str
    schema_version: str = CONNECTOR_SECRET_REF_SCHEMA_VERSION

    def __post_init__(self) -> None:
        for label in ("tenant_id", "connection_id", "provider", "name", "version"):
            _text(getattr(self, label), label)
        if not self.name.endswith("_ref"):
            raise ValueError("connector_connection.secret_name_must_be_reference")

    @property
    def reference_hash(self) -> str:
        return sha256_payload(self.to_dict())

    def to_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "connection_id": self.connection_id,
            "provider": self.provider,
            "name": self.name,
            "version": self.version,
            "redacted": True,
            "schema_version": self.schema_version,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "ConnectorSecretRefV1":
        return cls(
            tenant_id=_text(value.get("tenant_id"), "secret_ref.tenant_id"),
            connection_id=_text(
                value.get("connection_id"), "secret_ref.connection_id"
            ),
            provider=_text(value.get("provider"), "secret_ref.provider"),
            name=_text(value.get("name"), "secret_ref.name"),
            version=_text(value.get("version"), "secret_ref.version"),
        )


@dataclass(frozen=True)
class ConnectionBindingV1:
    tenant_id: str
    connection_id: str
    connector_id: str
    connector_release_id: str
    auth_scheme_id: str
    secret_refs: tuple[ConnectorSecretRefV1, ...]
    discovered_identity: Mapping[str, str]
    granted_scopes: tuple[str, ...]
    required_scopes: tuple[str, ...]
    allowed_resources: tuple[str, ...]
    status: str
    scope_drift: bool
    created_at: str
    updated_at: str
    expires_at: str
    state_version: int
    reason_code: str
    binding_hash: str
    schema_version: str = CONNECTION_BINDING_SCHEMA_VERSION

    @classmethod
    def create(
        cls,
        *,
        tenant_id: str,
        connection_id: str,
        connector_id: str,
        connector_release_id: str,
        auth_scheme_id: str,
        secret_refs: tuple[ConnectorSecretRefV1, ...],
        discovered_identity: Mapping[str, Any],
        granted_scopes: tuple[str, ...],
        required_scopes: tuple[str, ...],
        allowed_resources: tuple[str, ...],
        status: str,
        scope_drift: bool,
        created_at: str,
        expires_at: str,
    ) -> "ConnectionBindingV1":
        tenant = _text(tenant_id, "tenant_id")
        connection = _text(connection_id, "connection_id")
        refs = tuple(secret_refs)
        if not refs:
            raise ValueError("connector_connection.secret_refs_required")
        if any(
            ref.tenant_id != tenant or ref.connection_id != connection
            for ref in refs
        ):
            raise ValueError("connector_connection.secret_ref_binding_mismatch")
        if len({ref.name for ref in refs}) != len(refs):
            raise ValueError("connector_connection.secret_ref_duplicate")
        granted = _string_tuple(granted_scopes, "granted_scopes")
        required = _string_tuple(required_scopes, "required_scopes")
        resources = _string_tuple(allowed_resources, "allowed_resources")
        if not resources:
            raise ValueError("connector_connection.allowed_resources_required")
        normalized_status = _text(status, "status")
        if normalized_status not in _CONNECTION_STATUSES:
            raise ValueError("connector_connection.status_invalid")
        created = _iso(created_at)
        expires = _iso(expires_at)
        if _utc(expires) <= _utc(created):
            raise ValueError("connector_connection.expiry_invalid")
        value = cls(
            tenant_id=tenant,
            connection_id=connection,
            connector_id=_text(connector_id, "connector_id"),
            connector_release_id=_text(
                connector_release_id, "connector_release_id"
            ),
            auth_scheme_id=_text(auth_scheme_id, "auth_scheme_id"),
            secret_refs=refs,
            discovered_identity=_safe_mapping(
                discovered_identity, "discovered_identity"
            ),
            granted_scopes=granted,
            required_scopes=required,
            allowed_resources=resources,
            status=normalized_status,
            scope_drift=bool(scope_drift),
            created_at=created,
            updated_at=created,
            expires_at=expires,
            state_version=1,
            reason_code="connection_created",
            binding_hash="",
        )
        return replace(value, binding_hash=sha256_payload(value._hash_payload()))

    def _hash_payload(self) -> dict[str, Any]:
        payload = self.to_dict()
        payload.pop("binding_hash", None)
        return payload

    def to_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "connection_id": self.connection_id,
            "connector_id": self.connector_id,
            "connector_release_id": self.connector_release_id,
            "auth_scheme_id": self.auth_scheme_id,
            "secret_refs": [ref.to_dict() for ref in self.secret_refs],
            "discovered_identity": dict(self.discovered_identity),
            "granted_scopes": list(self.granted_scopes),
            "required_scopes": list(self.required_scopes),
            "allowed_resources": list(self.allowed_resources),
            "status": self.status,
            "scope_drift": self.scope_drift,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "expires_at": self.expires_at,
            "state_version": self.state_version,
            "reason_code": self.reason_code,
            "binding_hash": self.binding_hash,
            "schema_version": self.schema_version,
        }

    @property
    def external_authority_domain_id(self) -> str:
        """Stable provider-account collision domain derived from trusted discovery."""

        if not self.discovered_identity:
            raise ValueError(
                "connector_connection.external_authority_domain_identity_required"
            )
        return (
            f"{self.connector_id}:"
            + sha256_payload(
                {
                    "connector_id": self.connector_id,
                    "discovered_identity": dict(self.discovered_identity),
                }
            )
        )

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "ConnectionBindingV1":
        binding = cls(
            tenant_id=_text(value.get("tenant_id"), "tenant_id"),
            connection_id=_text(value.get("connection_id"), "connection_id"),
            connector_id=_text(value.get("connector_id"), "connector_id"),
            connector_release_id=_text(
                value.get("connector_release_id"), "connector_release_id"
            ),
            auth_scheme_id=_text(value.get("auth_scheme_id"), "auth_scheme_id"),
            secret_refs=tuple(
                ConnectorSecretRefV1.from_dict(item)
                for item in value.get("secret_refs") or ()
            ),
            discovered_identity=_safe_mapping(
                value.get("discovered_identity") or {}, "discovered_identity"
            ),
            granted_scopes=_string_tuple(
                value.get("granted_scopes") or [], "granted_scopes"
            ),
            required_scopes=_string_tuple(
                value.get("required_scopes") or [], "required_scopes"
            ),
            allowed_resources=_string_tuple(
                value.get("allowed_resources") or [], "allowed_resources"
            ),
            status=_text(value.get("status"), "status"),
            scope_drift=bool(value.get("scope_drift")),
            created_at=_iso(value.get("created_at")),
            updated_at=_iso(value.get("updated_at")),
            expires_at=_iso(value.get("expires_at")),
            state_version=int(value.get("state_version") or 0),
            reason_code=_text(value.get("reason_code"), "reason_code"),
            binding_hash=_text(value.get("binding_hash"), "binding_hash"),
        )
        if binding.status not in _CONNECTION_STATUSES:
            raise ValueError("connector_connection.status_invalid")
        if binding.state_version < 1:
            raise ValueError("connector_connection.state_version_invalid")
        if any(
            ref.tenant_id != binding.tenant_id
            or ref.connection_id != binding.connection_id
            for ref in binding.secret_refs
        ):
            raise ValueError("connector_connection.secret_ref_binding_mismatch")
        if sha256_payload(binding._hash_payload()) != binding.binding_hash:
            raise ValueError("connector_connection.binding_hash_mismatch")
        return binding


class SQLiteConnectionBindingStore:
    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._ensure_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(str(self.path), timeout=30)
        try:
            connection.execute("PRAGMA foreign_keys=ON")
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def _ensure_schema(self) -> None:
        with self._connect() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS connector_connection_bindings (
                    tenant_id TEXT NOT NULL,
                    connection_id TEXT NOT NULL,
                    state_version INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    binding_hash TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, connection_id)
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS connector_connection_events (
                    tenant_id TEXT NOT NULL,
                    connection_id TEXT NOT NULL,
                    state_version INTEGER NOT NULL,
                    reason_code TEXT NOT NULL,
                    payload_hash TEXT NOT NULL,
                    observed_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, connection_id, state_version)
                )
                """
            )

    def create(self, binding: ConnectionBindingV1) -> ConnectionBindingV1:
        payload = canonical_json(binding.to_dict())
        with self._connect() as connection:
            try:
                connection.execute(
                    """
                    INSERT INTO connector_connection_bindings
                    (tenant_id, connection_id, state_version, status, binding_hash, payload_json)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        binding.tenant_id,
                        binding.connection_id,
                        binding.state_version,
                        binding.status,
                        binding.binding_hash,
                        payload,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise ValueError("connector_connection.already_exists") from exc
            self._insert_event(connection, binding)
        return binding

    def get(
        self, *, tenant_id: str, connection_id: str
    ) -> ConnectionBindingV1 | None:
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT payload_json FROM connector_connection_bindings
                WHERE tenant_id = ? AND connection_id = ?
                """,
                (_text(tenant_id, "tenant_id"), _text(connection_id, "connection_id")),
            ).fetchone()
        if row is None:
            return None
        return ConnectionBindingV1.from_dict(json.loads(str(row[0])))

    def get_by_binding_hash(
        self,
        *,
        tenant_id: str,
        binding_hash: str,
    ) -> ConnectionBindingV1:
        tenant = _text(tenant_id, "tenant_id")
        expected_hash = _text(binding_hash, "binding_hash")
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT payload_json
                  FROM connector_connection_bindings
                 WHERE tenant_id = ? AND binding_hash = ?
                """,
                (tenant, expected_hash),
            ).fetchall()
        if not rows:
            raise ValueError("connector_connection.binding_hash_not_found")
        if len(rows) != 1:
            raise ValueError("connector_connection.binding_hash_ambiguous")
        return ConnectionBindingV1.from_dict(json.loads(str(rows[0][0])))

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
        normalized_status = _text(status, "status")
        if normalized_status not in _CONNECTION_STATUSES:
            raise ValueError("connector_connection.status_invalid")
        current = self.get(tenant_id=tenant_id, connection_id=connection_id)
        if current is None:
            raise ValueError("connector_connection.not_found")
        if current.state_version != expected_state_version:
            raise ValueError("connector_connection.state_version_conflict")
        candidate = replace(
            current,
            status=normalized_status,
            scope_drift=current.scope_drift if scope_drift is None else scope_drift,
            updated_at=_iso(observed_at),
            state_version=current.state_version + 1,
            reason_code=_text(reason_code, "reason_code"),
            binding_hash="",
        )
        candidate = replace(
            candidate,
            binding_hash=sha256_payload(candidate._hash_payload()),
        )
        payload = canonical_json(candidate.to_dict())
        with self._connect() as connection:
            cursor = connection.execute(
                """
                UPDATE connector_connection_bindings
                SET state_version = ?, status = ?, binding_hash = ?, payload_json = ?
                WHERE tenant_id = ? AND connection_id = ? AND state_version = ?
                """,
                (
                    candidate.state_version,
                    candidate.status,
                    candidate.binding_hash,
                    payload,
                    candidate.tenant_id,
                    candidate.connection_id,
                    expected_state_version,
                ),
            )
            if cursor.rowcount != 1:
                raise ValueError("connector_connection.state_version_conflict")
            self._insert_event(connection, candidate)
        return candidate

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
        """Record an administrator-approved provider permission change.

        Scope expansion is a versioned connection-state mutation. The binding
        remains ready only when the exact required set is present; any missing
        or unexpected provider grant is exposed as scope drift and quarantines
        the connection rather than silently widening worker authority.
        """

        current = self.get(
            tenant_id=tenant_id,
            connection_id=connection_id,
        )
        if current is None:
            raise ValueError("connector_connection.not_found")
        if current.state_version != expected_state_version:
            raise ValueError("connector_connection.state_version_conflict")
        required = _string_tuple(required_scopes, "required_scopes")
        granted = _string_tuple(granted_scopes, "granted_scopes")
        scope_drift = set(required) != set(granted)
        candidate = replace(
            current,
            required_scopes=required,
            granted_scopes=granted,
            status="quarantined" if scope_drift else "ready",
            scope_drift=scope_drift,
            updated_at=_iso(observed_at),
            state_version=current.state_version + 1,
            reason_code=_text(reason_code, "reason_code"),
            binding_hash="",
        )
        candidate = replace(
            candidate,
            binding_hash=sha256_payload(candidate._hash_payload()),
        )
        payload = canonical_json(candidate.to_dict())
        with self._connect() as connection:
            cursor = connection.execute(
                """
                UPDATE connector_connection_bindings
                SET state_version = ?, status = ?, binding_hash = ?,
                    payload_json = ?
                WHERE tenant_id = ? AND connection_id = ?
                  AND state_version = ?
                """,
                (
                    candidate.state_version,
                    candidate.status,
                    candidate.binding_hash,
                    payload,
                    candidate.tenant_id,
                    candidate.connection_id,
                    expected_state_version,
                ),
            )
            if cursor.rowcount != 1:
                raise ValueError(
                    "connector_connection.state_version_conflict"
                )
            self._insert_event(connection, candidate)
        return candidate

    @staticmethod
    def _insert_event(
        connection: sqlite3.Connection, binding: ConnectionBindingV1
    ) -> None:
        connection.execute(
            """
            INSERT INTO connector_connection_events
            (tenant_id, connection_id, state_version, reason_code, payload_hash, observed_at)
            VALUES (?, ?, ?, ?, ?, ?)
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


class ConnectorSecretProvider(Protocol):
    def put(self, ref: ConnectorSecretRefV1, value: str) -> None: ...

    def resolve(self, ref: ConnectorSecretRefV1) -> str: ...

    def delete(self, ref: ConnectorSecretRefV1) -> None: ...


class EncryptedDeveloperSecretProvider:
    """Machine-protected file provider for local development, not a cloud KMS."""

    provider_id = "developer_encrypted"

    def __init__(self, root: Path | str) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    def _path(self, ref: ConnectorSecretRefV1) -> Path:
        digest = sha256_payload(ref.to_dict()).removeprefix("sha256:")
        tenant_digest = sha256_payload(
            {"tenant_id": ref.tenant_id}
        ).removeprefix("sha256:")[:24]
        return self.root / tenant_digest / f"{digest}.secret"

    @staticmethod
    def _purpose(ref: ConnectorSecretRefV1) -> str:
        return (
            f"yuvin_connector:{ref.tenant_id}:{ref.connection_id}:"
            f"{ref.name}:{ref.version}"
        )

    def put(self, ref: ConnectorSecretRefV1, value: str) -> None:
        if not isinstance(value, str) or not value.strip():
            raise ValueError("connector_connection.secret_value_required")
        # Credentials are opaque bytes encoded as text. Trimming them can
        # invalidate PEM material, signatures, passwords, or provider tokens.
        secret = value
        path = self._path(ref)
        path.parent.mkdir(parents=True, exist_ok=True)
        protected = protect_secret(secret, purpose=self._purpose(ref))
        temp = path.with_suffix(".tmp")
        temp.write_text(canonical_json(protected), encoding="utf-8")
        try:
            os.chmod(temp, 0o600)
        except OSError:
            pass
        temp.replace(path)

    def resolve(self, ref: ConnectorSecretRefV1) -> str:
        path = self._path(ref)
        if not path.is_file():
            raise ValueError("connector_connection.secret_not_found")
        value = unprotect_secret(
            json.loads(path.read_text(encoding="utf-8")),
            purpose=self._purpose(ref),
        )
        if not value:
            raise ValueError("connector_connection.secret_resolution_failed")
        return value

    def delete(self, ref: ConnectorSecretRefV1) -> None:
        path = self._path(ref)
        if path.is_file():
            path.unlink()


@dataclass(frozen=True, repr=False)
class CredentialLeaseV1:
    lease_id: str
    tenant_id: str
    connection_id: str
    connector_id: str
    connector_release_id: str
    binding_hash: str
    deployment_id: str
    worker_id: str
    action_id: str
    attempt_id: str
    secret_names: tuple[str, ...]
    issued_at: str
    expires_at: str
    _secrets: Mapping[str, str] = field(repr=False, compare=False)
    schema_version: str = CREDENTIAL_LEASE_SCHEMA_VERSION

    def __repr__(self) -> str:
        return (
            "CredentialLeaseV1("
            f"lease_id={self.lease_id!r}, worker_id={self.worker_id!r}, "
            "secrets=<redacted>)"
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "lease_id": self.lease_id,
            "tenant_id": self.tenant_id,
            "connection_id": self.connection_id,
            "connector_id": self.connector_id,
            "connector_release_id": self.connector_release_id,
            "binding_hash": self.binding_hash,
            "deployment_id": self.deployment_id,
            "worker_id": self.worker_id,
            "action_id": self.action_id,
            "attempt_id": self.attempt_id,
            "secret_names": list(self.secret_names),
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "redacted": True,
            "schema_version": self.schema_version,
        }

    def resolve_for_worker(
        self,
        *,
        worker_id: str,
        action_id: str,
        attempt_id: str,
        now: datetime,
    ) -> dict[str, str]:
        if (
            worker_id != self.worker_id
            or action_id != self.action_id
            or attempt_id != self.attempt_id
        ):
            raise ValueError("connector_connection.credential_lease_binding_mismatch")
        if _utc(now) >= _utc(self.expires_at):
            raise ValueError("connector_connection.credential_lease_expired")
        return dict(self._secrets)


class ConnectorCredentialBroker:
    def __init__(
        self,
        *,
        binding_store: SQLiteConnectionBindingStore,
        secret_providers: Mapping[str, ConnectorSecretProvider],
        max_lease_seconds: int = 300,
    ) -> None:
        if max_lease_seconds < 1 or max_lease_seconds > 900:
            raise ValueError("connector_connection.max_lease_invalid")
        self.binding_store = binding_store
        self.secret_providers = dict(secret_providers)
        self.max_lease_seconds = max_lease_seconds

    def issue_lease(
        self,
        *,
        tenant_id: str,
        connection_id: str,
        connector_id: str,
        connector_release_id: str,
        deployment_id: str,
        worker_id: str,
        action_id: str,
        attempt_id: str,
        required_secret_names: tuple[str, ...],
        required_scopes: tuple[str, ...],
        target_resource: str,
        ttl_seconds: int,
        now: datetime,
    ) -> CredentialLeaseV1:
        binding = self.binding_store.get(
            tenant_id=tenant_id, connection_id=connection_id
        )
        if binding is None:
            raise ValueError("connector_connection.not_found")
        if binding.status != _READY_STATUS:
            raise ValueError("connector_connection.not_ready")
        if binding.scope_drift:
            raise ValueError("connector_connection.scope_drift")
        if _utc(now) >= _utc(binding.expires_at):
            raise ValueError("connector_connection.expired")
        if (
            binding.connector_id != connector_id
            or binding.connector_release_id != connector_release_id
        ):
            raise ValueError("connector_connection.connector_binding_mismatch")
        missing_scopes = sorted(set(required_scopes) - set(binding.granted_scopes))
        if missing_scopes:
            raise ValueError("connector_connection.required_scope_missing")
        if target_resource not in binding.allowed_resources:
            raise ValueError("connector_connection.resource_not_allowed")
        ttl = int(ttl_seconds)
        if ttl < 1 or ttl > self.max_lease_seconds:
            raise ValueError("connector_connection.credential_lease_ttl_invalid")
        refs = {ref.name: ref for ref in binding.secret_refs}
        names = _string_tuple(required_secret_names, "required_secret_names")
        if set(names) - set(refs):
            raise ValueError("connector_connection.secret_reference_missing")
        secrets: dict[str, str] = {}
        for name in names:
            ref = refs[name]
            provider = self.secret_providers.get(ref.provider)
            if provider is None:
                raise ValueError("connector_connection.secret_provider_missing")
            secrets[name] = provider.resolve(ref)
        issued = _utc(now)
        expires = issued + timedelta(seconds=ttl)
        public_binding = {
            "tenant_id": binding.tenant_id,
            "connection_id": binding.connection_id,
            "binding_hash": binding.binding_hash,
            "deployment_id": _text(deployment_id, "deployment_id"),
            "worker_id": _text(worker_id, "worker_id"),
            "action_id": _text(action_id, "action_id"),
            "attempt_id": _text(attempt_id, "attempt_id"),
            "secret_names": list(names),
            "issued_at": _iso(issued),
            "expires_at": _iso(expires),
        }
        return CredentialLeaseV1(
            lease_id=sha256_payload(public_binding),
            tenant_id=binding.tenant_id,
            connection_id=binding.connection_id,
            connector_id=binding.connector_id,
            connector_release_id=binding.connector_release_id,
            binding_hash=binding.binding_hash,
            deployment_id=public_binding["deployment_id"],
            worker_id=public_binding["worker_id"],
            action_id=public_binding["action_id"],
            attempt_id=public_binding["attempt_id"],
            secret_names=names,
            issued_at=public_binding["issued_at"],
            expires_at=public_binding["expires_at"],
            _secrets=secrets,
        )


__all__ = [
    "CONNECTION_BINDING_SCHEMA_VERSION",
    "CONNECTOR_SECRET_REF_SCHEMA_VERSION",
    "CREDENTIAL_LEASE_SCHEMA_VERSION",
    "ConnectionBindingV1",
    "ConnectorCredentialBroker",
    "ConnectorSecretProvider",
    "ConnectorSecretRefV1",
    "CredentialLeaseV1",
    "EncryptedDeveloperSecretProvider",
    "SQLiteConnectionBindingStore",
]
