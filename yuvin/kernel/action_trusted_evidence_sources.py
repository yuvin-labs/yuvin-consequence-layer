"""Trusted evidence source registry for Phase 9 proposal intake."""
from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field, fields, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from yuvin.kernel.action_evidence_contracts import CanonicalEvidenceRecordV2
from yuvin.kernel.action_proposal_intake_contracts import (
    CanonicalProposalEnvelopeV1,
    ConnectorActionContractSnapshotV2,
    canonical_json,
    sha256_payload,
)
from yuvin.kernel.action_transition_service import StoredActionRecord


TRUSTED_EVIDENCE_SOURCE_SCHEMA_VERSION = "yuvin.trusted_evidence_source.v1"
TRUSTED_EVIDENCE_SOURCE_STORE_SCHEMA_VERSION = "yuvin.trusted_evidence_source_store.v1"
PHASE9_SOURCE_RESOLVER_ID = "phase9_sqlite_source_resolver"
PHASE9_SOURCE_RESOLVER_BUILD_ID = "phase9_sqlite_source_resolver@1"
PHASE9_SOURCE_RESOLVER_TOOL_VERSION = "phase9-source-resolver@1"


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _plain(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, Mapping):
        return {str(key): _plain(item) for key, item in sorted(value.items(), key=lambda item: str(item[0]))}
    if isinstance(value, (tuple, list, set, frozenset)):
        return [_plain(item) for item in value]
    if hasattr(value, "to_dict"):
        return _plain(value.to_dict())
    return str(value)


def _mapping(value: Any) -> dict[str, Any]:
    return dict(value) if isinstance(value, Mapping) else {}


def _dataclass_dict(value: Any) -> dict[str, Any]:
    return {item.name: _plain(getattr(value, item.name)) for item in fields(value)}


def _text(value: Any, reason_code: str) -> str:
    text = str(value or "").strip()
    if not text:
        raise ValueError(reason_code)
    return text


@dataclass(frozen=True)
class TrustedEvidenceSourceSnapshotV1:
    handle: str
    tenant_id: str
    scope_id: str
    connector_id: str
    action_type: str
    subject_kind: str
    subject_id: str
    category: str
    source_system: str
    source_snapshot_id: str
    observed_at: str
    expires_at: str
    payload: Mapping[str, Any]
    parameter_bounds: Mapping[str, Any] = field(default_factory=dict)
    connector_release_id: str = ""
    connector_spec_hash: str = ""
    connector_contract_hash: str = ""
    adapter_build_id: str = ""
    source_response_hash: str = ""
    retrieval_command_id: str = ""
    source_read_receipt_hash: str = ""
    exact_source_identity: str = ""
    conflict_status: str = "clear"
    revocation_status: str = "active"
    schema_version: str = TRUSTED_EVIDENCE_SOURCE_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.schema_version != TRUSTED_EVIDENCE_SOURCE_SCHEMA_VERSION:
            raise ValueError("trusted_evidence_source.schema_version_mismatch")
        for field_name in (
            "handle",
            "tenant_id",
            "scope_id",
            "connector_id",
            "action_type",
            "subject_kind",
            "subject_id",
            "category",
            "source_system",
            "source_snapshot_id",
            "observed_at",
        ):
            object.__setattr__(self, field_name, _text(getattr(self, field_name), f"trusted_evidence_source.{field_name}_required"))
        object.__setattr__(self, "expires_at", str(self.expires_at or "").strip())
        object.__setattr__(self, "payload", _mapping(self.payload))
        object.__setattr__(self, "parameter_bounds", _mapping(self.parameter_bounds))
        for field_name in (
            "connector_release_id",
            "connector_spec_hash",
            "connector_contract_hash",
            "adapter_build_id",
            "source_response_hash",
            "retrieval_command_id",
            "source_read_receipt_hash",
        ):
            object.__setattr__(self, field_name, str(getattr(self, field_name) or "").strip())
        exact = str(self.exact_source_identity or "").strip()
        if not exact:
            exact = f"{self.connector_id}:{self.subject_id}"
        object.__setattr__(self, "exact_source_identity", exact)
        object.__setattr__(self, "conflict_status", str(self.conflict_status or "clear").strip())
        object.__setattr__(self, "revocation_status", str(self.revocation_status or "active").strip())

    @property
    def content_hash(self) -> str:
        return sha256_payload(self.payload)

    @property
    def snapshot_hash(self) -> str:
        return sha256_payload(self.to_dict())

    def to_dict(self) -> dict[str, Any]:
        payload = _dataclass_dict(self)
        payload["content_hash"] = self.content_hash
        return payload

    def to_record(self) -> CanonicalEvidenceRecordV2:
        coverage_metadata = {
            key: self.payload[key]
            for key in (
                "coverage_complete",
                "high_water_mark",
                "source_coverage",
                "source_availability",
            )
            if key in self.payload
        }
        return CanonicalEvidenceRecordV2(
            artifact_id=self.handle,
            tenant_id=self.tenant_id,
            scope_id=self.scope_id,
            subject_kind=self.subject_kind,
            subject_id=self.subject_id,
            category=self.category,
            source_system=self.source_system,
            exact_source_identity=self.exact_source_identity,
            source_snapshot_id=self.source_snapshot_id,
            observed_at=self.observed_at,
            expires_at=self.expires_at,
            content_hash=self.content_hash,
            issuer_id=self.source_system,
            verifier_id=PHASE9_SOURCE_RESOLVER_ID,
            verifier_build_id=PHASE9_SOURCE_RESOLVER_BUILD_ID,
            tool_version=PHASE9_SOURCE_RESOLVER_TOOL_VERSION,
            verification_status="verified",
            conflict_status=self.conflict_status,
            revocation_status=self.revocation_status,
            parameter_bounds=dict(self.parameter_bounds),
            applicability_claims={"connector_id": self.connector_id, "action_type": self.action_type},
            sanitized_metadata={
                "trusted_source_handle": self.handle,
                "trusted_source_snapshot_hash": self.snapshot_hash,
                "source_payload_hash": self.content_hash,
                "source_response_hash": self.source_response_hash,
                "retrieval_command_id": self.retrieval_command_id,
                "source_read_receipt_hash": self.source_read_receipt_hash,
                "adapter_build_id": self.adapter_build_id,
                **coverage_metadata,
            },
        )

    def with_updates(self, **updates: Any) -> "TrustedEvidenceSourceSnapshotV1":
        return replace(self, **updates)


@dataclass(frozen=True)
class TrustedResolvedEvidenceRecordV1:
    handle: str
    record: CanonicalEvidenceRecordV2
    source_snapshot_hash: str
    resolver_id: str = PHASE9_SOURCE_RESOLVER_ID
    resolver_build_id: str = PHASE9_SOURCE_RESOLVER_BUILD_ID
    resolution_hash: str = ""
    schema_version: str = "yuvin.trusted_resolved_evidence_record.v1"

    def __post_init__(self) -> None:
        handle = _text(self.handle, "trusted_resolved_evidence.handle_required")
        object.__setattr__(self, "handle", handle)
        object.__setattr__(self, "source_snapshot_hash", _text(self.source_snapshot_hash, "trusted_resolved_evidence.source_snapshot_hash_required"))
        object.__setattr__(self, "resolver_id", _text(self.resolver_id, "trusted_resolved_evidence.resolver_id_required"))
        object.__setattr__(self, "resolver_build_id", _text(self.resolver_build_id, "trusted_resolved_evidence.resolver_build_id_required"))
        expected = self.expected_resolution_hash()
        supplied = str(self.resolution_hash or "").strip()
        if supplied and supplied != expected:
            raise ValueError("trusted_resolved_evidence.resolution_hash_mismatch")
        object.__setattr__(self, "resolution_hash", supplied or expected)

    def expected_resolution_hash(self) -> str:
        return sha256_payload(
            {
                "handle": self.handle,
                "record": self.record.to_dict(),
                "source_snapshot_hash": self.source_snapshot_hash,
                "resolver_id": self.resolver_id,
                "resolver_build_id": self.resolver_build_id,
                "schema_version": self.schema_version,
            }
        )

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_dict(self)


@dataclass(frozen=True)
class ConnectorEvidenceIngestionCapabilityV1:
    tenant_id: str
    connector_id: str
    connector_release_id: str
    connector_spec_hash: str
    connector_contract_hash: str
    connector_implementation_hash: str
    action_type: str
    source_system: str
    adapter_build_id: str
    issued_to_component_id: str
    capability_issuer_id: str = "yuvin.connector_capability_authority"
    capability_hash: str = ""
    schema_version: str = "yuvin.connector_evidence_ingestion_capability.v1"

    def __post_init__(self) -> None:
        for field_name in (
            "tenant_id",
            "connector_id",
            "connector_release_id",
            "connector_spec_hash",
            "connector_contract_hash",
            "connector_implementation_hash",
            "action_type",
            "source_system",
            "adapter_build_id",
            "issued_to_component_id",
            "capability_issuer_id",
        ):
            object.__setattr__(self, field_name, _text(getattr(self, field_name), f"evidence_ingestion_capability.{field_name}_required"))
        expected = self.expected_capability_hash()
        supplied = str(self.capability_hash or "").strip()
        if supplied and supplied != expected:
            raise ValueError("evidence_ingestion_capability.hash_mismatch")
        object.__setattr__(self, "capability_hash", supplied or expected)

    def expected_capability_hash(self) -> str:
        payload = _dataclass_dict(self)
        payload["capability_hash"] = ""
        return sha256_payload(payload)

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_dict(self)


@dataclass(frozen=True)
class SourceReadReceiptV1:
    tenant_id: str
    connector_id: str
    connector_release_id: str
    connector_spec_hash: str
    connector_contract_hash: str
    action_type: str
    source_system: str
    adapter_build_id: str
    handle: str
    subject_id: str
    exact_source_identity: str
    retrieval_command_id: str
    source_response_hash: str
    observed_at: str
    expires_at: str
    authenticated: bool
    source_authentication_hash: str
    receipt_hash: str = ""
    schema_version: str = "yuvin.source_read_receipt.v1"

    def __post_init__(self) -> None:
        for field_name in (
            "tenant_id",
            "connector_id",
            "connector_release_id",
            "connector_spec_hash",
            "connector_contract_hash",
            "action_type",
            "source_system",
            "adapter_build_id",
            "handle",
            "subject_id",
            "exact_source_identity",
            "retrieval_command_id",
            "source_response_hash",
            "observed_at",
            "expires_at",
            "source_authentication_hash",
        ):
            object.__setattr__(self, field_name, _text(getattr(self, field_name), f"source_read_receipt.{field_name}_required"))
        if not self.authenticated:
            raise ValueError("source_read_receipt.authenticated_required")
        if not self.source_response_hash.startswith("sha256:"):
            raise ValueError("source_read_receipt.source_response_hash_required")
        if not self.source_authentication_hash.startswith("sha256:"):
            raise ValueError("source_read_receipt.source_authentication_hash_required")
        expected = self.expected_receipt_hash()
        supplied = str(self.receipt_hash or "").strip()
        if supplied and supplied != expected:
            raise ValueError("source_read_receipt.hash_mismatch")
        object.__setattr__(self, "receipt_hash", supplied or expected)

    def expected_receipt_hash(self) -> str:
        payload = _dataclass_dict(self)
        payload["receipt_hash"] = ""
        return sha256_payload(payload)

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_dict(self)


def connector_evidence_ingestion_capability(
    *,
    tenant_id: str,
    connector_snapshot: ConnectorActionContractSnapshotV2,
    source_system: str,
    adapter_build_id: str,
    issued_to_component_id: str,
) -> ConnectorEvidenceIngestionCapabilityV1:
    return ConnectorEvidenceIngestionCapabilityV1(
        tenant_id=tenant_id,
        connector_id=connector_snapshot.connector_id,
        connector_release_id=connector_snapshot.connector_release_id,
        connector_spec_hash=connector_snapshot.connector_spec_hash,
        connector_contract_hash=connector_snapshot.contract_hash,
        connector_implementation_hash=connector_snapshot.connector_implementation_hash,
        action_type=connector_snapshot.action_type,
        source_system=source_system,
        adapter_build_id=adapter_build_id,
        issued_to_component_id=issued_to_component_id,
    )


class _SQLiteTrustedEvidenceSourceStore:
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
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS trusted_evidence_sources_v1 (
                    tenant_id TEXT NOT NULL,
                    scope_id TEXT NOT NULL,
                    handle TEXT NOT NULL,
                    connector_id TEXT NOT NULL,
                    action_type TEXT NOT NULL,
                    subject_id TEXT NOT NULL,
                    source_snapshot_hash TEXT NOT NULL,
                    snapshot_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    schema_version TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, scope_id, handle)
                )
                """
            )

    def _store_snapshot(self, snapshot: TrustedEvidenceSourceSnapshotV1) -> TrustedEvidenceSourceSnapshotV1:
        _assert_snapshot_has_trust_bindings(snapshot)
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                """
                SELECT source_snapshot_hash FROM trusted_evidence_sources_v1
                 WHERE tenant_id = ? AND scope_id = ? AND handle = ?
                """,
                (snapshot.tenant_id, snapshot.scope_id, snapshot.handle),
            ).fetchone()
            if row is not None and row["source_snapshot_hash"] != snapshot.snapshot_hash:
                raise ValueError("trusted_evidence_source.handle_drift")
            connection.execute(
                """
                INSERT OR IGNORE INTO trusted_evidence_sources_v1 (
                    tenant_id, scope_id, handle, connector_id, action_type,
                    subject_id, source_snapshot_hash, snapshot_json, created_at, schema_version
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    snapshot.tenant_id,
                    snapshot.scope_id,
                    snapshot.handle,
                    snapshot.connector_id,
                    snapshot.action_type,
                    snapshot.subject_id,
                    snapshot.snapshot_hash,
                    canonical_json(snapshot.to_dict()),
                    _now_iso(),
                    TRUSTED_EVIDENCE_SOURCE_STORE_SCHEMA_VERSION,
                ),
            )
        return snapshot


class SQLiteConnectorEvidenceIngestionWriter(_SQLiteTrustedEvidenceSourceStore):
    def __init__(self, path: str | Path, *, capability: ConnectorEvidenceIngestionCapabilityV1) -> None:
        self.capability = capability
        super().__init__(path)

    def ingest_source_snapshot(
        self,
        snapshot: TrustedEvidenceSourceSnapshotV1,
        *,
        connector_snapshot: ConnectorActionContractSnapshotV2,
        source_read_receipt: SourceReadReceiptV1,
    ) -> TrustedEvidenceSourceSnapshotV1:
        _validate_capability_against_contract(self.capability, connector_snapshot)
        _validate_receipt_against_capability(source_read_receipt, self.capability)
        if snapshot.tenant_id != self.capability.tenant_id:
            raise ValueError("trusted_evidence_source.tenant_mismatch")
        if snapshot.connector_id != self.capability.connector_id:
            raise ValueError("trusted_evidence_source.connector_mismatch")
        if snapshot.action_type != self.capability.action_type:
            raise ValueError("trusted_evidence_source.action_type_mismatch")
        if snapshot.source_system != self.capability.source_system:
            raise ValueError("trusted_evidence_source.source_system_mismatch")
        if snapshot.handle != source_read_receipt.handle:
            raise ValueError("trusted_evidence_source.handle_mismatch")
        if snapshot.subject_id != source_read_receipt.subject_id:
            raise ValueError("trusted_evidence_source.subject_mismatch")
        if snapshot.exact_source_identity != source_read_receipt.exact_source_identity:
            raise ValueError("trusted_evidence_source.source_identity_mismatch")
        if snapshot.observed_at != source_read_receipt.observed_at:
            raise ValueError("trusted_evidence_source.observed_at_mismatch")
        if snapshot.expires_at != source_read_receipt.expires_at:
            raise ValueError("trusted_evidence_source.expires_at_mismatch")
        bound_snapshot = snapshot.with_updates(
            connector_release_id=self.capability.connector_release_id,
            connector_spec_hash=self.capability.connector_spec_hash,
            connector_contract_hash=self.capability.connector_contract_hash,
            adapter_build_id=self.capability.adapter_build_id,
            source_response_hash=source_read_receipt.source_response_hash,
            retrieval_command_id=source_read_receipt.retrieval_command_id,
            source_read_receipt_hash=source_read_receipt.receipt_hash,
        )
        return self._store_snapshot(bound_snapshot)


class SQLiteTrustedEvidenceSourceResolver(_SQLiteTrustedEvidenceSourceStore):

    def resolve_handles(
        self,
        handles: Iterable[str],
        *,
        action_record: StoredActionRecord,
        envelope: CanonicalProposalEnvelopeV1,
        contract_snapshot: ConnectorActionContractSnapshotV2,
        trusted_handles: Iterable[str] = (),
        allowed_categories: Iterable[str] = (),
    ) -> tuple[TrustedResolvedEvidenceRecordV1, ...]:
        claimed = tuple(str(handle or "").strip() for handle in handles or () if str(handle or "").strip())
        if not claimed:
            return ()
        kernel_acquired = {
            str(handle or "").strip()
            for handle in trusted_handles or ()
            if str(handle or "").strip()
        }
        admitted_handles = set(envelope.claimed_evidence_handles) | kernel_acquired
        resolved: list[TrustedResolvedEvidenceRecordV1] = []
        with self._connect() as connection:
            for handle in claimed:
                row = connection.execute(
                    """
                    SELECT * FROM trusted_evidence_sources_v1
                     WHERE tenant_id = ? AND scope_id = ? AND handle = ?
                    """,
                    (action_record.identity.tenant_id, action_record.identity.scope_id, handle),
                ).fetchone()
                if row is None:
                    continue
                snapshot_payload = json.loads(row["snapshot_json"])
                snapshot_payload.pop("content_hash", None)
                snapshot = TrustedEvidenceSourceSnapshotV1(**snapshot_payload)
                if snapshot.connector_id != contract_snapshot.connector_id:
                    continue
                if snapshot.connector_release_id != contract_snapshot.connector_release_id:
                    continue
                if snapshot.connector_spec_hash != contract_snapshot.connector_spec_hash:
                    continue
                if snapshot.connector_contract_hash != contract_snapshot.contract_hash:
                    continue
                if not snapshot.adapter_build_id or not snapshot.source_response_hash or not snapshot.retrieval_command_id:
                    continue
                if not snapshot.source_read_receipt_hash:
                    continue
                if snapshot.action_type != contract_snapshot.action_type:
                    continue
                permitted_categories = set(contract_snapshot.evidence_requirements or ()) | {
                    str(category or "").strip()
                    for category in allowed_categories or ()
                    if str(category or "").strip()
                }
                if permitted_categories and snapshot.category not in permitted_categories:
                    continue
                if handle not in admitted_handles:
                    continue
                record = snapshot.to_record()
                resolved.append(
                    TrustedResolvedEvidenceRecordV1(
                        handle=handle,
                        record=record,
                        source_snapshot_hash=snapshot.snapshot_hash,
                    )
                )
        return tuple(resolved)


def _assert_snapshot_has_trust_bindings(snapshot: TrustedEvidenceSourceSnapshotV1) -> None:
    for field_name in (
        "connector_release_id",
        "connector_spec_hash",
        "connector_contract_hash",
        "adapter_build_id",
        "source_response_hash",
        "retrieval_command_id",
        "source_read_receipt_hash",
    ):
        if not str(getattr(snapshot, field_name) or "").strip():
            raise ValueError(f"trusted_evidence_source.{field_name}_required")
    if not str(snapshot.source_response_hash).startswith("sha256:"):
        raise ValueError("trusted_evidence_source.source_response_hash_required")
    if not str(snapshot.source_read_receipt_hash).startswith("sha256:"):
        raise ValueError("trusted_evidence_source.source_read_receipt_hash_required")


def _validate_capability_against_contract(
    capability: ConnectorEvidenceIngestionCapabilityV1,
    connector_snapshot: ConnectorActionContractSnapshotV2,
) -> None:
    checks = (
        ("connector_id", capability.connector_id, connector_snapshot.connector_id),
        ("connector_release_id", capability.connector_release_id, connector_snapshot.connector_release_id),
        ("connector_spec_hash", capability.connector_spec_hash, connector_snapshot.connector_spec_hash),
        ("connector_contract_hash", capability.connector_contract_hash, connector_snapshot.contract_hash),
        ("connector_implementation_hash", capability.connector_implementation_hash, connector_snapshot.connector_implementation_hash),
        ("action_type", capability.action_type, connector_snapshot.action_type),
    )
    for label, actual, expected in checks:
        if actual != expected:
            raise ValueError(f"evidence_ingestion_capability.{label}_mismatch")


def _validate_receipt_against_capability(
    receipt: SourceReadReceiptV1,
    capability: ConnectorEvidenceIngestionCapabilityV1,
) -> None:
    checks = (
        ("tenant_id", receipt.tenant_id, capability.tenant_id),
        ("connector_id", receipt.connector_id, capability.connector_id),
        ("connector_release_id", receipt.connector_release_id, capability.connector_release_id),
        ("connector_spec_hash", receipt.connector_spec_hash, capability.connector_spec_hash),
        ("connector_contract_hash", receipt.connector_contract_hash, capability.connector_contract_hash),
        ("action_type", receipt.action_type, capability.action_type),
        ("source_system", receipt.source_system, capability.source_system),
        ("adapter_build_id", receipt.adapter_build_id, capability.adapter_build_id),
    )
    for label, actual, expected in checks:
        if actual != expected:
            raise ValueError(f"source_read_receipt.{label}_mismatch")


SQLiteTrustedEvidenceSourceRegistry = SQLiteTrustedEvidenceSourceResolver


__all__ = [
    "ConnectorEvidenceIngestionCapabilityV1",
    "PHASE9_SOURCE_RESOLVER_BUILD_ID",
    "PHASE9_SOURCE_RESOLVER_ID",
    "PHASE9_SOURCE_RESOLVER_TOOL_VERSION",
    "SQLiteConnectorEvidenceIngestionWriter",
    "SQLiteTrustedEvidenceSourceResolver",
    "SQLiteTrustedEvidenceSourceRegistry",
    "SourceReadReceiptV1",
    "TRUSTED_EVIDENCE_SOURCE_SCHEMA_VERSION",
    "TRUSTED_EVIDENCE_SOURCE_STORE_SCHEMA_VERSION",
    "TrustedEvidenceSourceSnapshotV1",
    "TrustedResolvedEvidenceRecordV1",
    "connector_evidence_ingestion_capability",
]
