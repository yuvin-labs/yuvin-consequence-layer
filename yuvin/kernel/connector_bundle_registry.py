"""Durable connector-bundle registry for Yuvin productization.

Connector bundles consolidate connector contract authority.  Existing in-memory
or console-specified connector contracts can be migrated into this registry, but
after activation the durable bundle is the product source of truth.
"""
from __future__ import annotations

import json
import sqlite3
from collections import defaultdict
from collections.abc import Iterable, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field, fields, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from yuvin.kernel.action_proposal_intake_contracts import (
    ConnectorActionContractSnapshotV2,
    canonical_json,
    sha256_payload,
)


CONNECTOR_BUNDLE_SCHEMA_VERSION = "yuvin.connector_bundle.v1"
CONNECTOR_BUNDLE_ACTIVATION_RECEIPT_SCHEMA_VERSION = "yuvin.connector_bundle.activation_receipt.v1"
CONNECTOR_BUNDLE_REGISTRY_SCHEMA_VERSION = "yuvin.connector_bundle_registry.v1"

CONNECTOR_QUALIFICATION_TIERS: tuple[str, ...] = (
    "development",
    "simulated",
    "external_sandbox",
    "customer_pilot",
    "production_certified_for_named_scope",
)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _tuple(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        value = (value,)
    return tuple(str(item or "").strip() for item in value if str(item or "").strip())


def _mapping(value: Any) -> dict[str, Any]:
    if value is None:
        return {}
    if isinstance(value, Mapping):
        return dict(value)
    if hasattr(value, "to_dict"):
        converted = value.to_dict()
        if isinstance(converted, Mapping):
            return dict(converted)
    raise ValueError("connector_bundle.mapping_required")


def _parse_time(value: str) -> datetime | None:
    text = str(value or "").strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = f"{text[:-1]}+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValueError("connector_bundle.invalid_time") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _plain(value: Any) -> Any:
    if isinstance(value, ConnectorActionContractSnapshotV2):
        return value.to_dict()
    if isinstance(value, Mapping):
        return {str(key): _plain(item) for key, item in sorted(value.items(), key=lambda item: str(item[0]))}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_plain(item) for item in value]
    return value


def _dataclass_dict(value: Any, *, include_content_hash: bool = True) -> dict[str, Any]:
    payload: dict[str, Any] = {}
    for item in fields(value):
        if not include_content_hash and item.name in {"content_hash", "activation_receipt"}:
            continue
        payload[item.name] = _plain(getattr(value, item.name))
    return payload


@dataclass(frozen=True)
class ConnectorBundleV1:
    connector_id: str
    tenant_id: str
    environment_id: str
    provider: str
    action_contracts: tuple[ConnectorActionContractSnapshotV2 | Mapping[str, Any], ...]
    implementation_build: str
    release_hash: str
    execution_adapter: str
    readback_adapter: str
    compensation_adapter: str
    secret_reference_names: tuple[str, ...]
    network_policy_ref: str
    rate_limit_contract: Mapping[str, Any]
    idempotency_contract: Mapping[str, Any]
    partial_effect_contract: Mapping[str, Any]
    source_identity_contract: Mapping[str, Any]
    qualification_tier: str
    qualification_receipt: Mapping[str, Any]
    effective_from: str
    expires_at: str
    content_hash: str = ""
    activation_receipt: Mapping[str, Any] = field(default_factory=dict)
    schema_version: str = CONNECTOR_BUNDLE_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.schema_version != CONNECTOR_BUNDLE_SCHEMA_VERSION:
            raise ValueError("connector_bundle.schema_version_mismatch")
        for field_name in (
            "connector_id",
            "tenant_id",
            "environment_id",
            "provider",
            "implementation_build",
            "release_hash",
            "execution_adapter",
            "readback_adapter",
            "network_policy_ref",
            "effective_from",
            "expires_at",
        ):
            value = str(getattr(self, field_name) or "").strip()
            if not value:
                raise ValueError(f"connector_bundle.{field_name}_required")
            object.__setattr__(self, field_name, value)
        object.__setattr__(self, "secret_reference_names", _tuple(self.secret_reference_names))
        contracts = tuple(
            item if isinstance(item, ConnectorActionContractSnapshotV2) else ConnectorActionContractSnapshotV2(**_mapping(item))
            for item in (self.action_contracts or ())
        )
        if not contracts:
            raise ValueError("connector_bundle.action_contracts_required")
        for contract in contracts:
            if contract.connector_id != self.connector_id:
                raise ValueError("connector_bundle.contract_connector_mismatch")
        object.__setattr__(self, "action_contracts", contracts)
        for field_name in (
            "rate_limit_contract",
            "idempotency_contract",
            "partial_effect_contract",
            "source_identity_contract",
            "qualification_receipt",
            "activation_receipt",
        ):
            object.__setattr__(self, field_name, _mapping(getattr(self, field_name)))
        if not str(self.release_hash or "").startswith("sha256:"):
            raise ValueError("connector_bundle.release_hash_required")
        if self.qualification_tier not in CONNECTOR_QUALIFICATION_TIERS:
            raise ValueError("connector_bundle.unknown_qualification_tier")
        if self.qualification_tier != "development" and not self.qualification_receipt:
            raise ValueError("connector_bundle.qualification_receipt_required")
        expires_at = _parse_time(self.expires_at)
        if expires_at is not None and expires_at <= (_parse_time(self.effective_from) or datetime.min.replace(tzinfo=timezone.utc)):
            raise ValueError("connector_bundle.expires_before_effective")
        content_hash = str(self.content_hash or "").strip()
        recomputed_hash = sha256_payload(_dataclass_dict(self, include_content_hash=False))
        if content_hash and content_hash != recomputed_hash:
            raise ValueError("connector_bundle.content_hash_mismatch")
        object.__setattr__(self, "content_hash", content_hash or recomputed_hash)

    @classmethod
    def from_mapping(cls, payload: Mapping[str, Any]) -> "ConnectorBundleV1":
        return cls(**_mapping(payload))

    @classmethod
    def from_snapshots(
        cls,
        *,
        tenant_id: str,
        environment_id: str,
        connector_id: str,
        snapshots: Iterable[ConnectorActionContractSnapshotV2],
        qualification_tier: str = "development",
        provider: str = "",
    ) -> "ConnectorBundleV1":
        contracts = tuple(snapshots)
        if not contracts:
            raise ValueError("connector_bundle.action_contracts_required")
        release_hash = sha256_payload(
            {
                "connector_id": connector_id,
                "contract_hashes": [contract.contract_hash for contract in contracts],
            }
        )
        return cls(
            connector_id=connector_id,
            tenant_id=tenant_id,
            environment_id=environment_id,
            provider=provider or connector_id,
            action_contracts=contracts,
            implementation_build=sha256_payload(
                {
                    "connector_id": connector_id,
                    "implementation_hashes": [contract.connector_implementation_hash for contract in contracts],
                }
            ),
            release_hash=release_hash,
            execution_adapter=f"{connector_id}.execution_adapter",
            readback_adapter=f"{connector_id}.readback_adapter",
            compensation_adapter=f"{connector_id}.compensation_adapter",
            secret_reference_names=tuple(
                sorted({name for contract in contracts for name in contract.secret_reference_fields})
            ),
            network_policy_ref=f"{connector_id}.network_policy.default",
            rate_limit_contract={"mode": "development", "max_attempts_per_minute": 60},
            idempotency_contract={
                contract.action_type: list(contract.idempotency_fields)
                for contract in contracts
            },
            partial_effect_contract={"classification": "fail_closed_until_source_readback"},
            source_identity_contract={
                contract.action_type: dict(contract.canonical_source_identity_rules)
                for contract in contracts
            },
            qualification_tier=qualification_tier,
            qualification_receipt={
                "schema_version": "yuvin.connector_qualification.development.v1",
                "scope": "development only",
                "contract_hashes": [contract.contract_hash for contract in contracts],
            }
            if qualification_tier != "development"
            else {},
            effective_from="2026-07-25T00:00:00Z",
            expires_at="2027-07-25T00:00:00Z",
        )

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_dict(self)

    def with_activation_receipt(self, receipt: Mapping[str, Any]) -> "ConnectorBundleV1":
        return replace(self, activation_receipt=dict(receipt))

    @property
    def action_contract_map(self) -> dict[str, ConnectorActionContractSnapshotV2]:
        return {contract.action_type: contract for contract in self.action_contracts}


@dataclass(frozen=True)
class ConnectorBundleActivationReceiptV1:
    activation_id: str
    tenant_id: str
    environment_id: str
    connector_id: str
    content_hash: str
    qualification_tier: str
    activation_principal_id: str
    activated_at: str
    previous_active_content_hash: str = ""
    migration_source_hash: str = ""
    schema_version: str = CONNECTOR_BUNDLE_ACTIVATION_RECEIPT_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_dict(self)


class SQLiteConnectorBundleRegistry:
    """Append-only connector-bundle registry with active connector pointers."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connect(self):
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
                CREATE TABLE IF NOT EXISTS connector_bundle_revisions_v1 (
                    tenant_id TEXT NOT NULL,
                    environment_id TEXT NOT NULL,
                    connector_id TEXT NOT NULL,
                    content_hash TEXT NOT NULL,
                    bundle_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, environment_id, connector_id, content_hash)
                );

                CREATE TABLE IF NOT EXISTS connector_bundle_active_v1 (
                    tenant_id TEXT NOT NULL,
                    environment_id TEXT NOT NULL,
                    connector_id TEXT NOT NULL,
                    content_hash TEXT NOT NULL,
                    activation_id TEXT NOT NULL,
                    receipt_json TEXT NOT NULL,
                    activated_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, environment_id, connector_id),
                    FOREIGN KEY (tenant_id, environment_id, connector_id, content_hash)
                        REFERENCES connector_bundle_revisions_v1(tenant_id, environment_id, connector_id, content_hash)
                );
                """
            )

    def activate(
        self,
        bundle: ConnectorBundleV1 | Mapping[str, Any],
        *,
        activation_principal_id: str,
        legacy_authority_snapshots: Iterable[ConnectorActionContractSnapshotV2 | Mapping[str, Any]] = (),
        replace_active: bool = False,
    ) -> ConnectorBundleActivationReceiptV1:
        compiled = bundle if isinstance(bundle, ConnectorBundleV1) else ConnectorBundleV1.from_mapping(bundle)
        principal = str(activation_principal_id or "").strip()
        if not principal:
            raise ValueError("connector_bundle.activation_principal_required")
        expires_at = _parse_time(compiled.expires_at)
        if expires_at is not None and expires_at <= datetime.now(timezone.utc):
            raise ValueError("connector_bundle.expired")
        migration_source_hash = self._validate_legacy_authority(compiled, legacy_authority_snapshots)
        now = _now_iso()
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            existing_revision = connection.execute(
                """
                SELECT bundle_json FROM connector_bundle_revisions_v1
                 WHERE tenant_id = ? AND environment_id = ? AND connector_id = ? AND content_hash = ?
                """,
                (compiled.tenant_id, compiled.environment_id, compiled.connector_id, compiled.content_hash),
            ).fetchone()
            if existing_revision is not None:
                stored = ConnectorBundleV1.from_mapping(json.loads(existing_revision["bundle_json"]))
                if stored.to_dict() != compiled.to_dict():
                    raise ValueError("connector_bundle.revision_immutable")
            active = connection.execute(
                """
                SELECT * FROM connector_bundle_active_v1
                 WHERE tenant_id = ? AND environment_id = ? AND connector_id = ?
                """,
                (compiled.tenant_id, compiled.environment_id, compiled.connector_id),
            ).fetchone()
            previous_hash = str(active["content_hash"]) if active else ""
            if active is not None and previous_hash == compiled.content_hash:
                raise ValueError("connector_bundle.duplicate_active_bundle")
            if active is not None and not replace_active:
                raise ValueError("connector_bundle.active_contract_ambiguous")
            connection.execute(
                """
                INSERT OR IGNORE INTO connector_bundle_revisions_v1 (
                    tenant_id, environment_id, connector_id, content_hash, bundle_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    compiled.tenant_id,
                    compiled.environment_id,
                    compiled.connector_id,
                    compiled.content_hash,
                    canonical_json(compiled.to_dict()),
                    now,
                ),
            )
            activation_id = sha256_payload(
                {
                    "tenant_id": compiled.tenant_id,
                    "environment_id": compiled.environment_id,
                    "connector_id": compiled.connector_id,
                    "content_hash": compiled.content_hash,
                    "qualification_tier": compiled.qualification_tier,
                    "activation_principal_id": principal,
                    "previous_active_content_hash": previous_hash,
                    "migration_source_hash": migration_source_hash,
                }
            )
            receipt = ConnectorBundleActivationReceiptV1(
                activation_id=activation_id,
                tenant_id=compiled.tenant_id,
                environment_id=compiled.environment_id,
                connector_id=compiled.connector_id,
                content_hash=compiled.content_hash,
                qualification_tier=compiled.qualification_tier,
                activation_principal_id=principal,
                activated_at=now,
                previous_active_content_hash=previous_hash,
                migration_source_hash=migration_source_hash,
            )
            connection.execute(
                """
                INSERT OR REPLACE INTO connector_bundle_active_v1 (
                    tenant_id, environment_id, connector_id, content_hash,
                    activation_id, receipt_json, activated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    compiled.tenant_id,
                    compiled.environment_id,
                    compiled.connector_id,
                    compiled.content_hash,
                    activation_id,
                    canonical_json(receipt.to_dict()),
                    now,
                ),
            )
        return receipt

    def _validate_legacy_authority(
        self,
        bundle: ConnectorBundleV1,
        snapshots: Iterable[ConnectorActionContractSnapshotV2 | Mapping[str, Any]],
    ) -> str:
        normalized = tuple(
            item if isinstance(item, ConnectorActionContractSnapshotV2) else ConnectorActionContractSnapshotV2(**_mapping(item))
            for item in snapshots
        )
        if not normalized:
            return ""
        available = {
            (snapshot.connector_id, snapshot.action_type): snapshot.contract_hash
            for snapshot in normalized
        }
        for contract in bundle.action_contracts:
            legacy_hash = available.get((contract.connector_id, contract.action_type))
            if legacy_hash is None:
                raise ValueError("connector_bundle.legacy_authority_missing_contract")
            if legacy_hash != contract.contract_hash:
                raise ValueError("connector_bundle.legacy_authority_disagreement")
        return sha256_payload([snapshot.to_dict() for snapshot in normalized])

    def list_active(self, *, tenant_id: str, environment_id: str = "") -> tuple[ConnectorBundleV1, ...]:
        tenant = str(tenant_id or "").strip()
        environment = str(environment_id or "").strip()
        if not tenant:
            return ()
        params: list[Any] = [tenant]
        where = "active.tenant_id = ?"
        if environment:
            where += " AND active.environment_id = ?"
            params.append(environment)
        with self._connect() as connection:
            rows = connection.execute(
                f"""
                SELECT rev.bundle_json, active.receipt_json
                  FROM connector_bundle_active_v1 active
                  JOIN connector_bundle_revisions_v1 rev
                    ON active.tenant_id = rev.tenant_id
                   AND active.environment_id = rev.environment_id
                   AND active.connector_id = rev.connector_id
                   AND active.content_hash = rev.content_hash
                 WHERE {where}
                 ORDER BY active.connector_id, active.environment_id
                """,
                tuple(params),
            ).fetchall()
        return tuple(self._bundle_from_row(row) for row in rows)

    def get_active(self, *, tenant_id: str, environment_id: str, connector_id: str) -> ConnectorBundleV1:
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT rev.bundle_json, active.receipt_json
                  FROM connector_bundle_active_v1 active
                  JOIN connector_bundle_revisions_v1 rev
                    ON active.tenant_id = rev.tenant_id
                   AND active.environment_id = rev.environment_id
                   AND active.connector_id = rev.connector_id
                   AND active.content_hash = rev.content_hash
                 WHERE active.tenant_id = ? AND active.environment_id = ? AND active.connector_id = ?
                """,
                (
                    str(tenant_id or "").strip(),
                    str(environment_id or "").strip(),
                    str(connector_id or "").strip(),
                ),
            ).fetchone()
        if row is None:
            raise KeyError("connector_bundle.not_found")
        return self._bundle_from_row(row)

    def resolve_contract(
        self,
        *,
        tenant_id: str,
        environment_id: str,
        connector_id: str,
        action_type: str,
    ) -> ConnectorActionContractSnapshotV2:
        bundle = self.get_active(tenant_id=tenant_id, environment_id=environment_id, connector_id=connector_id)
        contract = bundle.action_contract_map.get(str(action_type or "").strip())
        if contract is None:
            raise KeyError("connector_bundle.action_not_declared")
        return contract

    def _bundle_from_row(self, row: sqlite3.Row) -> ConnectorBundleV1:
        bundle = ConnectorBundleV1.from_mapping(json.loads(row["bundle_json"]))
        receipt = json.loads(row["receipt_json"])
        return bundle.with_activation_receipt(receipt)


def connector_bundles_from_snapshot_registry(
    snapshot_registry: Any,
    *,
    tenant_id: str,
    environment_id: str,
    qualification_tier: str = "development",
) -> tuple[ConnectorBundleV1, ...]:
    by_connector: dict[str, list[ConnectorActionContractSnapshotV2]] = defaultdict(list)
    snapshots = tuple(snapshot_registry.snapshots())
    for snapshot in snapshots:
        by_connector[snapshot.connector_id].append(snapshot)
    return tuple(
        ConnectorBundleV1.from_snapshots(
            tenant_id=tenant_id,
            environment_id=environment_id,
            connector_id=connector_id,
            snapshots=tuple(sorted(items, key=lambda item: item.action_type)),
            qualification_tier=qualification_tier,
        )
        for connector_id, items in sorted(by_connector.items())
    )


__all__ = [
    "CONNECTOR_BUNDLE_ACTIVATION_RECEIPT_SCHEMA_VERSION",
    "CONNECTOR_BUNDLE_REGISTRY_SCHEMA_VERSION",
    "CONNECTOR_BUNDLE_SCHEMA_VERSION",
    "CONNECTOR_QUALIFICATION_TIERS",
    "ConnectorBundleActivationReceiptV1",
    "ConnectorBundleV1",
    "SQLiteConnectorBundleRegistry",
    "connector_bundles_from_snapshot_registry",
]
