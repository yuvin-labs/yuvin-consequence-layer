"""Productization contracts over the canonical Yuvin governance kernel.

These contracts are product authoring and readiness objects. They do not write
canonical action state and they do not grant execution authority. Activation
persists immutable, hash-bound workflow-pack revisions plus receipts that can
be consumed by the console, API v2, and readiness checks.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Mapping


WORKFLOW_PACK_SCHEMA_VERSION = "yuvin.workflow_pack.v1"
ACTIVATION_RECEIPT_SCHEMA_VERSION = "yuvin.workflow_pack_activation_receipt.v1"
SAFETY_CASE_SCHEMA_VERSION = "yuvin.safety_case_graph.v1"
PRODUCTIZATION_REGISTRY_SCHEMA_VERSION = "yuvin.productization_registry.v1"
POLICY_IR_SCHEMA_VERSION = "yuvin.policy_ir.v1"
APPROVAL_ROUTE_SCHEMA_VERSION = "yuvin.approval_route.v1"
IDENTITY_PROVIDER_CONTRACT_SCHEMA_VERSION = "yuvin.identity_provider_contract.v1"
EVIDENCE_SOURCE_CONTRACT_SCHEMA_VERSION = "yuvin.evidence_source_contract.v1"
OUTCOME_VERIFICATION_CONTRACT_SCHEMA_VERSION = "yuvin.outcome_verification_contract.v1"
WORKER_TOPOLOGY_CONTRACT_SCHEMA_VERSION = "yuvin.worker_topology_contract.v1"
API_V2_COMMAND_SHADOW_SCHEMA_VERSION = "yuvin.api_v2_command_shadow.v1"
SDK_ADAPTER_CONTRACT_SCHEMA_VERSION = "yuvin.sdk_adapter_contract.v1"
WORKFLOW_PACK_QUALIFICATION_SCHEMA_VERSION = "yuvin.workflow_pack_qualification.v1"
CONSOLE_MIGRATION_STAGE_SCHEMA_VERSION = "yuvin.console_migration_stage.v1"
RELEASE_QUALIFICATION_SCOPE_SCHEMA_VERSION = "yuvin.release_qualification_scope.v1"


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_optional_time(value: str) -> datetime | None:
    text = _text(value)
    if not text:
        return None
    if text.endswith("Z"):
        text = f"{text[:-1]}+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ProductizationContractError("invalid_time", "Expected ISO-8601 timestamp.") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def canonical_json(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sha256_payload(payload: Any) -> str:
    return "sha256:" + hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


def _text(value: Any) -> str:
    return str(value or "").strip()


def _list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    if isinstance(value, tuple):
        return list(value)
    raise ProductizationContractError("invalid_list", "Expected a list value.")


class ProductizationContractError(ValueError):
    """Fail-closed product contract validation error."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"{code}: {message}")


@dataclass(frozen=True)
class CompiledWorkflowPackV1:
    tenant_id: str
    environment: str
    workflow_id: str
    revision_id: str
    display_name: str
    pack_hash: str
    normalized_pack: dict[str, Any]
    dependency_refs: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": WORKFLOW_PACK_SCHEMA_VERSION,
            "tenant_id": self.tenant_id,
            "environment": self.environment,
            "workflow_id": self.workflow_id,
            "revision_id": self.revision_id,
            "display_name": self.display_name,
            "pack_hash": self.pack_hash,
            "dependency_refs": list(self.dependency_refs),
            "normalized_pack": self.normalized_pack,
        }


@dataclass(frozen=True)
class WorkflowPackActivationReceiptV1:
    tenant_id: str
    environment: str
    workflow_id: str
    revision_id: str
    pack_hash: str
    actor_id: str
    activated_at: str
    receipt_hash: str
    superseded_revision_id: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": ACTIVATION_RECEIPT_SCHEMA_VERSION,
            "tenant_id": self.tenant_id,
            "environment": self.environment,
            "workflow_id": self.workflow_id,
            "revision_id": self.revision_id,
            "pack_hash": self.pack_hash,
            "actor_id": self.actor_id,
            "activated_at": self.activated_at,
            "receipt_hash": self.receipt_hash,
            "superseded_revision_id": self.superseded_revision_id,
            "mutation_target": "workflow_pack_active_revision",
            "canonical_action_state_mutated": False,
        }


@dataclass(frozen=True)
class SafetyCaseNodeV1:
    node_id: str
    category: str
    status: str
    required: bool
    reason: str
    remediation: str
    dependency_hash: str = ""

    @property
    def ready(self) -> bool:
        return self.status == "ready"

    def to_dict(self) -> dict[str, Any]:
        return {
            "node_id": self.node_id,
            "category": self.category,
            "status": self.status,
            "required": self.required,
            "reason": self.reason,
            "remediation": self.remediation,
            "dependency_hash": self.dependency_hash,
        }


@dataclass(frozen=True)
class SafetyCaseGraphV1:
    tenant_id: str
    environment: str
    workflow_id: str
    revision_id: str
    pack_hash: str
    nodes: Mapping[str, SafetyCaseNodeV1]

    @property
    def blocking_node_ids(self) -> list[str]:
        return [
            node_id
            for node_id, node in sorted(self.nodes.items())
            if node.required and not node.ready
        ]

    @property
    def ready(self) -> bool:
        return not self.blocking_node_ids

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SAFETY_CASE_SCHEMA_VERSION,
            "tenant_id": self.tenant_id,
            "environment": self.environment,
            "workflow_id": self.workflow_id,
            "revision_id": self.revision_id,
            "pack_hash": self.pack_hash,
            "ready": self.ready,
            "mutation_allowed": False,
            "blocking_node_ids": self.blocking_node_ids,
            "nodes": {node_id: node.to_dict() for node_id, node in sorted(self.nodes.items())},
            "generated_at": _now_iso(),
        }


class SQLiteProductizationRegistry:
    """SQLite-backed immutable workflow-pack revision registry."""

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
                CREATE TABLE IF NOT EXISTS workflow_pack_revisions_v1 (
                    tenant_id TEXT NOT NULL,
                    environment TEXT NOT NULL,
                    workflow_id TEXT NOT NULL,
                    revision_id TEXT NOT NULL,
                    display_name TEXT NOT NULL,
                    pack_hash TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    activated_at TEXT NOT NULL,
                    activated_by TEXT NOT NULL,
                    receipt_hash TEXT NOT NULL,
                    schema_version TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, environment, workflow_id, revision_id)
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS workflow_pack_active_v1 (
                    tenant_id TEXT NOT NULL,
                    environment TEXT NOT NULL,
                    workflow_id TEXT NOT NULL,
                    revision_id TEXT NOT NULL,
                    pack_hash TEXT NOT NULL,
                    activated_at TEXT NOT NULL,
                    activated_by TEXT NOT NULL,
                    receipt_hash TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, environment, workflow_id)
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS workflow_pack_receipts_v1 (
                    receipt_hash TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    environment TEXT NOT NULL,
                    workflow_id TEXT NOT NULL,
                    revision_id TEXT NOT NULL,
                    receipt_json TEXT NOT NULL,
                    schema_version TEXT NOT NULL
                )
                """
            )

    def activate(self, compiled: CompiledWorkflowPackV1, *, actor_id: str) -> WorkflowPackActivationReceiptV1:
        actor = _text(actor_id)
        if not actor:
            raise ProductizationContractError("actor_required", "Activation requires a trusted actor.")
        activated_at = _now_iso()
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            active = connection.execute(
                """
                SELECT revision_id, pack_hash FROM workflow_pack_active_v1
                 WHERE tenant_id = ? AND environment = ? AND workflow_id = ?
                """,
                (compiled.tenant_id, compiled.environment, compiled.workflow_id),
            ).fetchone()
            if active is not None and str(active["revision_id"]) == compiled.revision_id:
                raise ProductizationContractError(
                    "duplicate_active_revision",
                    "This workflow-pack revision is already active.",
                )
            existing = connection.execute(
                """
                SELECT pack_hash FROM workflow_pack_revisions_v1
                 WHERE tenant_id = ? AND environment = ? AND workflow_id = ? AND revision_id = ?
                """,
                (compiled.tenant_id, compiled.environment, compiled.workflow_id, compiled.revision_id),
            ).fetchone()
            if existing is not None and str(existing["pack_hash"]) != compiled.pack_hash:
                raise ProductizationContractError(
                    "revision_identity_drift",
                    "An immutable workflow-pack revision cannot change payload hash.",
                )
            receipt_base = {
                "schema_version": ACTIVATION_RECEIPT_SCHEMA_VERSION,
                "tenant_id": compiled.tenant_id,
                "environment": compiled.environment,
                "workflow_id": compiled.workflow_id,
                "revision_id": compiled.revision_id,
                "pack_hash": compiled.pack_hash,
                "actor_id": actor,
                "activated_at": activated_at,
                "superseded_revision_id": str(active["revision_id"]) if active is not None else "",
                "mutation_target": "workflow_pack_active_revision",
                "canonical_action_state_mutated": False,
            }
            receipt_hash = sha256_payload(receipt_base)
            receipt = WorkflowPackActivationReceiptV1(
                tenant_id=compiled.tenant_id,
                environment=compiled.environment,
                workflow_id=compiled.workflow_id,
                revision_id=compiled.revision_id,
                pack_hash=compiled.pack_hash,
                actor_id=actor,
                activated_at=activated_at,
                superseded_revision_id=receipt_base["superseded_revision_id"],
                receipt_hash=receipt_hash,
            )
            if existing is None:
                connection.execute(
                    """
                    INSERT INTO workflow_pack_revisions_v1 (
                        tenant_id, environment, workflow_id, revision_id,
                        display_name, pack_hash, payload_json, activated_at,
                        activated_by, receipt_hash, schema_version
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        compiled.tenant_id,
                        compiled.environment,
                        compiled.workflow_id,
                        compiled.revision_id,
                        compiled.display_name,
                        compiled.pack_hash,
                        canonical_json(compiled.normalized_pack),
                        activated_at,
                        actor,
                        receipt_hash,
                        PRODUCTIZATION_REGISTRY_SCHEMA_VERSION,
                    ),
                )
            connection.execute(
                """
                INSERT INTO workflow_pack_active_v1 (
                    tenant_id, environment, workflow_id, revision_id,
                    pack_hash, activated_at, activated_by, receipt_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(tenant_id, environment, workflow_id)
                DO UPDATE SET
                    revision_id = excluded.revision_id,
                    pack_hash = excluded.pack_hash,
                    activated_at = excluded.activated_at,
                    activated_by = excluded.activated_by,
                    receipt_hash = excluded.receipt_hash
                """,
                (
                    compiled.tenant_id,
                    compiled.environment,
                    compiled.workflow_id,
                    compiled.revision_id,
                    compiled.pack_hash,
                    activated_at,
                    actor,
                    receipt_hash,
                ),
            )
            connection.execute(
                """
                INSERT INTO workflow_pack_receipts_v1 (
                    receipt_hash, tenant_id, environment, workflow_id,
                    revision_id, receipt_json, schema_version
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    receipt_hash,
                    compiled.tenant_id,
                    compiled.environment,
                    compiled.workflow_id,
                    compiled.revision_id,
                    canonical_json(receipt.to_dict()),
                    ACTIVATION_RECEIPT_SCHEMA_VERSION,
                ),
            )
        return receipt

    def list_active(self, *, tenant_id: str, environment: str) -> list[CompiledWorkflowPackV1]:
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT r.* FROM workflow_pack_revisions_v1 r
                JOIN workflow_pack_active_v1 a
                  ON r.tenant_id = a.tenant_id
                 AND r.environment = a.environment
                 AND r.workflow_id = a.workflow_id
                 AND r.revision_id = a.revision_id
                 WHERE r.tenant_id = ? AND r.environment = ?
                 ORDER BY r.workflow_id
                """,
                (_text(tenant_id), _text(environment)),
            ).fetchall()
        return [self._compiled_from_row(row) for row in rows]

    def get_active(self, *, tenant_id: str, environment: str, workflow_id: str) -> CompiledWorkflowPackV1 | None:
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT r.* FROM workflow_pack_revisions_v1 r
                JOIN workflow_pack_active_v1 a
                  ON r.tenant_id = a.tenant_id
                 AND r.environment = a.environment
                 AND r.workflow_id = a.workflow_id
                 AND r.revision_id = a.revision_id
                 WHERE r.tenant_id = ? AND r.environment = ? AND r.workflow_id = ?
                """,
                (_text(tenant_id), _text(environment), _text(workflow_id)),
            ).fetchone()
        return self._compiled_from_row(row) if row is not None else None

    def get_revision(
        self,
        *,
        tenant_id: str,
        environment: str,
        workflow_id: str,
        revision_id: str,
    ) -> CompiledWorkflowPackV1 | None:
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT * FROM workflow_pack_revisions_v1
                 WHERE tenant_id = ? AND environment = ? AND workflow_id = ? AND revision_id = ?
                """,
                (_text(tenant_id), _text(environment), _text(workflow_id), _text(revision_id)),
            ).fetchone()
        return self._compiled_from_row(row) if row is not None else None

    @staticmethod
    def _compiled_from_row(row: sqlite3.Row) -> CompiledWorkflowPackV1:
        payload = json.loads(str(row["payload_json"]))
        return CompiledWorkflowPackV1(
            tenant_id=str(row["tenant_id"]),
            environment=str(row["environment"]),
            workflow_id=str(row["workflow_id"]),
            revision_id=str(row["revision_id"]),
            display_name=str(row["display_name"]),
            pack_hash=str(row["pack_hash"]),
            normalized_pack=payload,
            dependency_refs=tuple(_dependency_ref(dep) for dep in payload.get("dependencies") or ()),
        )


class YuvinProductizationService:
    """Workflow-pack and safety-case service for API v2 and console-next."""

    def __init__(self, registry: SQLiteProductizationRegistry) -> None:
        self.registry = registry

    def compile_workflow_pack(
        self,
        payload: Mapping[str, Any],
        *,
        dependency_hashes: Mapping[str, str] | None = None,
    ) -> CompiledWorkflowPackV1:
        normalized = normalize_workflow_pack(payload, dependency_hashes=dependency_hashes or {})
        return CompiledWorkflowPackV1(
            tenant_id=normalized["tenant_id"],
            environment=normalized["environment"],
            workflow_id=normalized["workflow_id"],
            revision_id=normalized["revision_id"],
            display_name=normalized["display_name"],
            pack_hash=sha256_payload(normalized),
            normalized_pack=normalized,
            dependency_refs=tuple(_dependency_ref(dep) for dep in normalized.get("dependencies") or ()),
        )

    def activate_workflow_pack(
        self,
        payload: Mapping[str, Any],
        *,
        actor_id: str,
        dependency_hashes: Mapping[str, str] | None = None,
    ) -> WorkflowPackActivationReceiptV1:
        compiled = self.compile_workflow_pack(payload, dependency_hashes=dependency_hashes or {})
        declared = _text(payload.get("declared_hash"))
        if declared and declared != compiled.pack_hash:
            raise ProductizationContractError("forged_hash", "Declared workflow-pack hash does not match content.")
        return self.registry.activate(compiled, actor_id=actor_id)

    def list_workflow_packs(self, *, tenant_id: str, environment: str) -> list[CompiledWorkflowPackV1]:
        return self.registry.list_active(tenant_id=tenant_id, environment=environment)

    def get_workflow_pack(
        self,
        *,
        tenant_id: str,
        environment: str,
        workflow_id: str,
    ) -> CompiledWorkflowPackV1 | None:
        return self.registry.get_active(tenant_id=tenant_id, environment=environment, workflow_id=workflow_id)

    def rollback_workflow_pack(
        self,
        *,
        tenant_id: str,
        environment: str,
        workflow_id: str,
        target_revision_id: str,
        actor_id: str,
    ) -> WorkflowPackActivationReceiptV1:
        compiled = self.registry.get_revision(
            tenant_id=tenant_id,
            environment=environment,
            workflow_id=workflow_id,
            revision_id=target_revision_id,
        )
        if compiled is None:
            raise ProductizationContractError(
                "rollback_revision_not_found",
                "Cannot roll back to a workflow-pack revision that is not already recorded.",
            )
        return self.registry.activate(compiled, actor_id=actor_id)

    def safety_case(
        self,
        *,
        tenant_id: str,
        environment: str,
        workflow_id: str,
        dependency_statuses: Mapping[str, Mapping[str, Any]] | None = None,
    ) -> SafetyCaseGraphV1:
        pack = self.get_workflow_pack(tenant_id=tenant_id, environment=environment, workflow_id=workflow_id)
        if pack is None:
            raise ProductizationContractError("workflow_pack_not_found", "No active workflow pack exists for this scope.")
        return compile_safety_case_graph(pack, dependency_statuses=dependency_statuses or {})


def normalize_workflow_pack(
    payload: Mapping[str, Any],
    *,
    dependency_hashes: Mapping[str, str],
) -> dict[str, Any]:
    if _text(payload.get("schema_version")) != WORKFLOW_PACK_SCHEMA_VERSION:
        raise ProductizationContractError("schema_version_mismatch", "Unsupported workflow-pack schema.")
    tenant_id = _required_scope(payload, "tenant_id")
    environment = _required_scope(payload, "environment")
    workflow_id = _required_identifier(payload, "workflow_id")
    revision_id = _required_identifier(payload, "revision_id")
    display_name = _text(payload.get("display_name")) or workflow_id.replace("_", " ").title()
    action_kinds = tuple(_required_identifier({"value": item}, "value") for item in _list(payload.get("action_kinds")))
    if not action_kinds:
        raise ProductizationContractError("missing_action_kinds", "Workflow pack requires at least one action kind.")
    dependencies = tuple(_normalize_dependency(dep, dependency_hashes=dependency_hashes) for dep in _list(payload.get("dependencies")))
    normalized = {
        "schema_version": WORKFLOW_PACK_SCHEMA_VERSION,
        "tenant_id": tenant_id,
        "environment": environment,
        "workflow_id": workflow_id,
        "revision_id": revision_id,
        "display_name": display_name,
        "action_kinds": list(action_kinds),
        "guardrail_bundle": _normalize_mapping(payload.get("guardrail_bundle"), "guardrail_bundle"),
        "approval_route": _normalize_mapping(payload.get("approval_route"), "approval_route"),
        "connector_bundle": _normalize_mapping(payload.get("connector_bundle"), "connector_bundle"),
        "evidence_sources": [_normalize_mapping(item, "evidence_source") for item in _list(payload.get("evidence_sources"))],
        "outcome_verification": _normalize_mapping(payload.get("outcome_verification"), "outcome_verification"),
        "dependencies": [dict(dep) for dep in dependencies],
    }
    _validate_policy_bounds(normalized)
    return normalized


def compile_safety_case_graph(
    pack: CompiledWorkflowPackV1,
    *,
    dependency_statuses: Mapping[str, Mapping[str, Any]],
) -> SafetyCaseGraphV1:
    nodes: dict[str, SafetyCaseNodeV1] = {}
    for dependency in pack.normalized_pack.get("dependencies") or ():
        ref = _dependency_ref(dependency)
        nodes[ref] = _node_from_status(
            node_id=ref,
            category=str(dependency.get("kind") or "dependency"),
            dependency_hash=str(dependency.get("hash") or ""),
            status_payload=dependency_statuses.get(ref),
        )
    for source in pack.normalized_pack.get("evidence_sources") or ():
        source_id = _text(source.get("source_id"))
        ref = f"evidence_source:{source_id}"
        nodes[ref] = _node_from_status(
            node_id=ref,
            category="evidence_source",
            dependency_hash=sha256_payload(source),
            status_payload=dependency_statuses.get(ref),
            remediation=f"Connect and certify trusted evidence source {source_id}.",
        )
    for worker_id in ("readback", "compensation"):
        ref = f"worker:{worker_id}"
        nodes[ref] = _node_from_status(
            node_id=ref,
            category="worker",
            dependency_hash="",
            status_payload=dependency_statuses.get(ref),
            remediation=f"Start and verify the durable {worker_id} worker.",
        )
    return SafetyCaseGraphV1(
        tenant_id=pack.tenant_id,
        environment=pack.environment,
        workflow_id=pack.workflow_id,
        revision_id=pack.revision_id,
        pack_hash=pack.pack_hash,
        nodes=nodes,
    )


def sample_workflow_packs_v1() -> list[dict[str, Any]]:
    """Return non-active catalog templates for the first commercial packs."""
    return [
        _sample_pack("github_deployment_assurance", "GitHub Deployment Assurance", "github", "create_pull_request"),
        _sample_pack("stripe_refund_operations", "Stripe Refund Operations", "stripe", "issue_refund"),
        _sample_pack("security_endpoint_isolation", "Security Endpoint Isolation", "endpoint_security", "isolate_endpoint"),
        _sample_pack("banking_fee_reversal", "Banking Fee Reversal", "banking_core", "reverse_fee"),
        _sample_pack("utility_switching_assurance", "Utility Switching Assurance", "utility_control", "switching_order"),
    ]


def default_productization_catalog() -> dict[str, Any]:
    """Return the built-in, non-authoritative product catalog.

    The catalog gives console-next product language before a tenant activates
    its own immutable workflow-pack revision. Every item defaults to blocked
    activation until the tenant supplies scoped identity, policy, connector,
    evidence, outcome verification, worker, and sandbox evidence.
    """
    packs = [
        _catalog_pack(
            pack_id="github_deployment_assurance",
            title="GitHub Deployment Assurance",
            domain="software_delivery",
            connector_id="github",
            action_kind="merge_pull_request",
        ),
        _catalog_pack(
            pack_id="stripe_refund_operations",
            title="Stripe Refund Operations",
            domain="payments",
            connector_id="stripe",
            action_kind="issue_refund",
        ),
        _catalog_pack(
            pack_id="security_endpoint_isolation",
            title="Security Endpoint Isolation",
            domain="cybersecurity",
            connector_id="endpoint_security",
            action_kind="isolate_endpoint",
        ),
        _catalog_pack(
            pack_id="banking_fee_reversal",
            title="Banking Fee Reversal",
            domain="banking",
            connector_id="banking_core",
            action_kind="reverse_fee",
        ),
        _catalog_pack(
            pack_id="utility_switching_assurance",
            title="Utility Switching Assurance",
            domain="critical_infrastructure",
            connector_id="utility_control",
            action_kind="switching_order",
        ),
    ]
    policies = [
        {
            "policy_id": f"{pack['pack_id']}.default_policy",
            "workflow_pack_id": pack["pack_id"],
            "status": "draft_template",
            "activation_allowed": False,
            "reason_codes": ["tenant_policy_not_activated"],
        }
        for pack in packs
    ]
    approval_routes = [
        {
            "approval_route_id": f"{pack['pack_id']}.approval",
            "workflow_pack_id": pack["pack_id"],
            "status": "draft_template",
            "self_approval_allowed": False,
            "reason_codes": ["approval_route_not_activated"],
        }
        for pack in packs
    ]
    connector_bundles = [
        {
            "connector_bundle_id": f"{pack['connector_id']}.bundle",
            "connector_id": pack["connector_id"],
            "workflow_pack_id": pack["pack_id"],
            "qualification_tier": pack["qualification_tier"],
            "status": "requires_tenant_certification",
            "activation_allowed": False,
            "reason_codes": ["connector_not_certified_for_tenant"],
        }
        for pack in packs
    ]
    evidence_sources = [
        {
            "evidence_source_id": f"{pack['connector_id']}.source",
            "workflow_pack_id": pack["pack_id"],
            "status": "requires_binding",
            "freshness_required": True,
            "activation_allowed": False,
            "reason_codes": ["trusted_evidence_source_missing"],
        }
        for pack in packs
    ]
    outcome_verifications = [
        {
            "outcome_verification_id": f"{pack['pack_id']}.readback",
            "workflow_pack_id": pack["pack_id"],
            "status": "requires_source_readback",
            "activation_allowed": False,
            "reason_codes": ["outcome_verification_not_proven"],
        }
        for pack in packs
    ]
    safety_cases = [_catalog_safety_case(pack) for pack in packs]
    return {
        "schema_version": "yuvin.productization_catalog.v1",
        "workflow_packs": packs,
        "policies": policies,
        "approval_routes": approval_routes,
        "connector_bundles": connector_bundles,
        "evidence_sources": evidence_sources,
        "outcome_verifications": outcome_verifications,
        "safety_cases": safety_cases,
    }


def catalog_index(catalog: Mapping[str, Any]) -> dict[str, Any]:
    payload = {
        "schema_version": "yuvin.productization_catalog_index.v1",
        "workflow_packs": list(catalog.get("workflow_packs") or ()),
        "policies": list(catalog.get("policies") or ()),
        "approval_routes": list(catalog.get("approval_routes") or ()),
        "connector_bundles": list(catalog.get("connector_bundles") or ()),
        "evidence_sources": list(catalog.get("evidence_sources") or ()),
        "outcome_verifications": list(catalog.get("outcome_verifications") or ()),
        "safety_cases": list(catalog.get("safety_cases") or ()),
    }
    payload["activation_allowed_count"] = sum(
        1 for pack in payload["workflow_packs"] if bool(pack.get("activation_allowed"))
    )
    payload["blocked_pack_count"] = len(payload["workflow_packs"]) - payload["activation_allowed_count"]
    payload["catalog_hash"] = sha256_payload(payload)
    return payload


def productization_readiness_summary(catalog: Mapping[str, Any]) -> dict[str, Any]:
    index = catalog_index(catalog)
    blocking_nodes = [
        node
        for case in index["safety_cases"]
        for node in case.get("nodes", [])
        if node.get("status") != "ready"
    ]
    reason_codes = sorted(
        {
            str(code)
            for pack in index["workflow_packs"]
            for code in pack.get("reason_codes", [])
            if str(code)
        }
        | {
            str(code)
            for node in blocking_nodes
            for code in node.get("reason_codes", [])
            if str(code)
        }
    )
    return {
        "schema_version": "yuvin.productization_readiness.v1",
        "status": "ready" if not blocking_nodes and index["workflow_packs"] else "needs_configuration",
        "plain_reason": (
            "All configured workflow packs have ready safety cases."
            if not blocking_nodes and index["workflow_packs"]
            else "Workflow packs are templates until tenant identity, policy, connector, evidence, readback, and worker dependencies are activated."
        ),
        "activation_allowed_count": index["activation_allowed_count"],
        "blocked_pack_count": index["blocked_pack_count"],
        "blocking_node_count": len(blocking_nodes),
        "reason_codes": reason_codes,
        "catalog_hash": index["catalog_hash"],
    }


def compile_policy_ir_v1(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Compile customer policy into Yuvin-owned deterministic PolicyIRV1.

    The IR is intentionally small. External policy sources such as OPA, Cedar,
    CEL, guided forms, or optional intelligence are authoring inputs only; this
    normalized IR is the product-plane artifact that receives a hash and can be
    bound to action decisions.
    """
    if _text(payload.get("schema_version")) != POLICY_IR_SCHEMA_VERSION:
        raise ProductizationContractError("policy_schema_version_mismatch", "Unsupported policy IR schema.")
    tenant_id = _required_scope(payload, "tenant_id")
    environment = _required_scope(payload, "environment")
    policy_id = _required_identifier(payload, "policy_id")
    revision_id = _required_identifier(payload, "revision_id")
    source_kind = _text(payload.get("source_kind")) or "guided"
    if source_kind not in {"guided", "builder", "yaml", "json", "opa", "cedar", "cel"}:
        raise ProductizationContractError("unknown_policy_source_kind", "Policy source kind is not supported.")
    if bool(payload.get("llm_generated")) and bool(payload.get("activation_requested")):
        raise ProductizationContractError("llm_policy_auto_activation", "LLM-authored policy may draft only.")
    rules = []
    for raw_rule in _list(payload.get("rules")):
        if not isinstance(raw_rule, Mapping):
            raise ProductizationContractError("invalid_policy_rule", "Policy rule must be an object.")
        rule = dict(json.loads(canonical_json(raw_rule)))
        rule_id = _required_identifier(rule, "rule_id")
        decision = _text(rule.get("decision"))
        if decision in {"", "allow"}:
            raise ProductizationContractError("ambiguous_allow", "Policy rules must use allow_to_attempt or a blocking decision.")
        if decision not in {"allow_to_attempt", "deny", "require_approval", "require_evidence"}:
            raise ProductizationContractError("unknown_policy_decision", "Policy decision is not supported.")
        kind = _text(rule.get("kind"))
        if kind == "amount_limit":
            if not _text(rule.get("currency")):
                raise ProductizationContractError("currency_mismatch", "Amount-limit rule requires currency.")
            try:
                if int(rule.get("max_amount_minor")) <= 0:
                    raise ValueError
            except Exception as exc:
                raise ProductizationContractError("missing_numeric_bound", "Amount-limit rule requires a positive bound.") from exc
        if bool(rule.get("simulator_mutates_history")):
            raise ProductizationContractError("simulator_attempts_mutation", "Policy simulator must be read-only.")
        if rule.get("required_roles") == []:
            raise ProductizationContractError("missing_role", "Policy rule declares an empty role requirement.")
        rule["rule_id"] = rule_id
        rules.append(rule)
    if not rules:
        raise ProductizationContractError("policy_rules_required", "Policy IR requires at least one rule.")
    normalized = {
        "schema_version": POLICY_IR_SCHEMA_VERSION,
        "tenant_id": tenant_id,
        "environment": environment,
        "policy_id": policy_id,
        "revision_id": revision_id,
        "source_kind": source_kind,
        "compiled_to_yuvin_ir": True,
        "rules": rules,
        "decision_receipt_required": True,
        "history_mutation_allowed": False,
    }
    normalized["policy_hash"] = sha256_payload(normalized)
    return normalized


def simulate_policy_ir_v1(policy_ir: Mapping[str, Any], action_inputs: list[Mapping[str, Any]]) -> dict[str, Any]:
    policy = compile_policy_ir_v1(policy_ir) if "policy_hash" not in policy_ir else dict(policy_ir)
    rows = []
    for action in action_inputs:
        if _text(action.get("tenant_id")) != policy["tenant_id"] or _text(action.get("environment")) != policy["environment"]:
            rows.append(
                {
                    "action_id": _text(action.get("action_id")) or "unknown",
                    "decision": "deny",
                    "reason_code": "tenant_or_environment_mismatch",
                }
            )
            continue
        decision = "allow_to_attempt"
        reason = "policy_allows_attempt"
        for rule in policy["rules"]:
            if _text(rule.get("kind")) == "amount_limit":
                amount = int(action.get("amount_minor") or 0)
                if _text(action.get("currency")) != _text(rule.get("currency")):
                    decision, reason = "deny", "currency_mismatch"
                    break
                if amount > int(rule.get("max_amount_minor") or 0):
                    decision, reason = "deny", "amount_limit_exceeded"
                    break
            if _text(rule.get("decision")) == "require_approval":
                decision, reason = "require_approval", "approval_required"
        rows.append(
            {
                "action_id": _text(action.get("action_id")) or "unknown",
                "decision": decision,
                "reason_code": reason,
            }
        )
    result = {
        "schema_version": "yuvin.policy_simulation.v1",
        "policy_hash": policy["policy_hash"],
        "history_mutated": False,
        "advisory_business_impact": True,
        "result_rows": rows,
    }
    result["simulation_hash"] = sha256_payload(result)
    return result


def compile_approval_route_v1(payload: Mapping[str, Any]) -> dict[str, Any]:
    if _text(payload.get("schema_version")) != APPROVAL_ROUTE_SCHEMA_VERSION:
        raise ProductizationContractError("approval_route_schema_version_mismatch", "Unsupported approval route schema.")
    tenant_id = _required_scope(payload, "tenant_id")
    environment = _required_scope(payload, "environment")
    route_id = _required_identifier(payload, "approval_route_id")
    revision_id = _required_identifier(payload, "revision_id")
    stages = []
    seen_stage_ids: set[str] = set()
    for raw_stage in _list(payload.get("stages")):
        if not isinstance(raw_stage, Mapping):
            raise ProductizationContractError("invalid_approval_stage", "Approval stage must be an object.")
        stage = dict(json.loads(canonical_json(raw_stage)))
        stage_id = _required_identifier(stage, "stage_id")
        if stage_id in seen_stage_ids:
            raise ProductizationContractError("duplicate_approval_stage", "Approval stage IDs must be unique.")
        seen_stage_ids.add(stage_id)
        if bool(stage.get("self_approval_allowed")):
            raise ProductizationContractError("proposer_self_approves", "Maker-checker separation is required.")
        roles = tuple(_required_identifier({"value": role}, "value") for role in _list(stage.get("required_roles")))
        if not roles:
            raise ProductizationContractError("missing_role", "Approval stage requires at least one role.")
        try:
            quorum = int(stage.get("quorum"))
        except Exception as exc:
            raise ProductizationContractError("invalid_quorum", "Approval quorum must be an integer.") from exc
        if quorum <= 0 or quorum > len(set(roles)):
            raise ProductizationContractError("quorum_identity_reused", "Approval quorum exceeds distinct role capacity.")
        if _text(stage.get("tenant_id")) and _text(stage.get("tenant_id")) != tenant_id:
            raise ProductizationContractError("wrong_tenant_role", "Approval stage tenant does not match route tenant.")
        expiry = _parse_optional_time(_text(stage.get("delegation_expires_at")))
        if expiry is not None and expiry <= datetime.now(timezone.utc):
            raise ProductizationContractError("delegated_authority_expired", "Delegated authority has expired.")
        stages.append(
            {
                "stage_id": stage_id,
                "required_roles": list(roles),
                "quorum": quorum,
                "ordered": bool(stage.get("ordered", True)),
                "self_approval_allowed": False,
                "step_up_required": bool(stage.get("step_up_required", False)),
            }
        )
    if not stages:
        raise ProductizationContractError("approval_stages_required", "Approval route requires stages.")
    normalized = {
        "schema_version": APPROVAL_ROUTE_SCHEMA_VERSION,
        "tenant_id": tenant_id,
        "environment": environment,
        "approval_route_id": route_id,
        "revision_id": revision_id,
        "stages": stages,
        "revocation_supported": bool(payload.get("revocation_supported", True)),
        "decision_receipt_required": True,
    }
    normalized["approval_route_hash"] = sha256_payload(normalized)
    return normalized


def compile_identity_provider_contract_v1(payload: Mapping[str, Any]) -> dict[str, Any]:
    if _text(payload.get("schema_version")) != IDENTITY_PROVIDER_CONTRACT_SCHEMA_VERSION:
        raise ProductizationContractError("identity_schema_version_mismatch", "Unsupported identity provider schema.")
    tenant_id = _required_scope(payload, "tenant_id")
    environment = _required_scope(payload, "environment")
    provider_id = _required_identifier(payload, "identity_provider_id")
    mode = _text(payload.get("mode"))
    production_mode = bool(payload.get("production_mode"))
    if mode not in {"local_development", "oidc_jwks", "trusted_proxy", "spiffe"}:
        raise ProductizationContractError("identity_mode_unsupported", "Identity mode is not supported.")
    if production_mode and mode == "local_development":
        raise ProductizationContractError("browser_identity_not_production_authority", "Local identity is development-only.")
    if production_mode and mode == "trusted_proxy" and not (
        bool(payload.get("resolver_configured")) and bool(payload.get("proxy_attestation_required"))
    ):
        raise ProductizationContractError("trusted_proxy_without_attestation", "Trusted proxy identity needs a configured resolver and attestation.")
    if mode == "oidc_jwks":
        for field in ("issuer", "audience", "jwks_url"):
            if not _text(payload.get(field)):
                raise ProductizationContractError(f"{field}_required", f"OIDC/JWKS identity requires {field}.")
        if not isinstance(payload.get("group_role_mapping"), Mapping) or not payload.get("group_role_mapping"):
            raise ProductizationContractError("group_mapping_required", "OIDC/JWKS identity requires group-to-role mapping.")
    normalized = {
        "schema_version": IDENTITY_PROVIDER_CONTRACT_SCHEMA_VERSION,
        "tenant_id": tenant_id,
        "environment": environment,
        "identity_provider_id": provider_id,
        "mode": mode,
        "production_mode": production_mode,
        "issuer": _text(payload.get("issuer")),
        "audience": _text(payload.get("audience")),
        "jwks_url_configured": bool(_text(payload.get("jwks_url"))),
        "session_revocation_supported": bool(payload.get("session_revocation_supported", False)),
        "step_up_supported": bool(payload.get("step_up_supported", False)),
        "workload_identity_supported": bool(payload.get("workload_identity_supported", False)),
    }
    normalized["identity_provider_hash"] = sha256_payload(normalized)
    return normalized


def compile_evidence_source_contract_v1(payload: Mapping[str, Any]) -> dict[str, Any]:
    if _text(payload.get("schema_version")) != EVIDENCE_SOURCE_CONTRACT_SCHEMA_VERSION:
        raise ProductizationContractError("evidence_source_schema_version_mismatch", "Unsupported evidence source schema.")
    tenant_id = _required_scope(payload, "tenant_id")
    environment = _required_scope(payload, "environment")
    source_id = _required_identifier(payload, "evidence_source_id")
    connector_id = _required_identifier(payload, "connector_id")
    writer = _text(payload.get("trusted_writer"))
    if writer in {"proposal_client", "agent", "browser"}:
        raise ProductizationContractError("proposal_side_evidence_minting", "Proposal clients may not mint trusted evidence.")
    if not writer.startswith("connector_owned:"):
        raise ProductizationContractError("trusted_writer_required", "Trusted evidence requires connector-owned ingestion.")
    freshness_seconds = int(payload.get("freshness_seconds") or 0)
    if freshness_seconds <= 0:
        raise ProductizationContractError("source_freshness_required", "Evidence source requires a positive freshness window.")
    allowed_fields = tuple(_required_identifier({"value": item}, "value") for item in _list(payload.get("allowed_fields")))
    if not allowed_fields:
        raise ProductizationContractError("allowed_evidence_fields_required", "Evidence source requires an allowlist of fields.")
    if any(field.lower() in {"secret", "credential", "token", "api_key"} for field in allowed_fields):
        raise ProductizationContractError("secret_in_product_contract", "Evidence source allowlist contains credential fields.")
    normalized = {
        "schema_version": EVIDENCE_SOURCE_CONTRACT_SCHEMA_VERSION,
        "tenant_id": tenant_id,
        "environment": environment,
        "evidence_source_id": source_id,
        "connector_id": connector_id,
        "adapter_build": _required_identifier(payload, "adapter_build"),
        "trusted_writer": writer,
        "freshness_seconds": freshness_seconds,
        "source_clock_required": bool(payload.get("source_clock_required", True)),
        "quality_minimum": _text(payload.get("quality_minimum")) or "authoritative",
        "allowed_fields": list(allowed_fields),
        "redaction_required": True,
    }
    normalized["evidence_source_hash"] = sha256_payload(normalized)
    return normalized


def compile_outcome_verification_contract_v1(payload: Mapping[str, Any]) -> dict[str, Any]:
    if _text(payload.get("schema_version")) != OUTCOME_VERIFICATION_CONTRACT_SCHEMA_VERSION:
        raise ProductizationContractError("outcome_schema_version_mismatch", "Unsupported outcome verification schema.")
    tenant_id = _required_scope(payload, "tenant_id")
    environment = _required_scope(payload, "environment")
    verification_id = _required_identifier(payload, "outcome_verification_id")
    if bool(payload.get("verified_on_connector_response")):
        raise ProductizationContractError("connector_response_is_not_outcome", "Connector response cannot produce VERIFIED.")
    if not bool(payload.get("independent_source_required", True)):
        raise ProductizationContractError("independent_source_required", "Outcome verification requires independent source readback.")
    identity_bindings = tuple(_required_identifier({"value": item}, "value") for item in _list(payload.get("identity_bindings")))
    if not identity_bindings:
        raise ProductizationContractError("source_identity_binding_required", "Outcome verification requires identity bindings.")
    max_clock_skew_seconds = int(payload.get("max_clock_skew_seconds") or 0)
    if max_clock_skew_seconds <= 0 or max_clock_skew_seconds > 300:
        raise ProductizationContractError("source_clock_skew", "Outcome source clock skew must be bounded to 300 seconds or less.")
    normalized = {
        "schema_version": OUTCOME_VERIFICATION_CONTRACT_SCHEMA_VERSION,
        "tenant_id": tenant_id,
        "environment": environment,
        "outcome_verification_id": verification_id,
        "authoritative_source_id": _required_identifier(payload, "authoritative_source_id"),
        "identity_bindings": list(identity_bindings),
        "expected_state_predicate": _text(payload.get("expected_state_predicate")) or "source_matches_expected_effect",
        "max_clock_skew_seconds": max_clock_skew_seconds,
        "partial_effect_classifier": _text(payload.get("partial_effect_classifier")) or "settlement_pending",
        "verified_terminal_state": "VERIFIED",
    }
    normalized["outcome_verification_hash"] = sha256_payload(normalized)
    return normalized


def compile_worker_topology_contract_v1(payload: Mapping[str, Any]) -> dict[str, Any]:
    if _text(payload.get("schema_version")) != WORKER_TOPOLOGY_CONTRACT_SCHEMA_VERSION:
        raise ProductizationContractError("worker_topology_schema_version_mismatch", "Unsupported worker topology schema.")
    topology_id = _required_identifier(payload, "topology_id")
    topology_tier = _text(payload.get("topology_tier")) or "local_development"
    storage_backend = _text(payload.get("storage_backend"))
    if topology_tier not in {"local_development", "team", "enterprise"}:
        raise ProductizationContractError("worker_topology_unknown_tier", "Worker topology tier is not supported.")
    if bool(payload.get("distributed_cache_canonical")):
        raise ProductizationContractError("cache_cannot_be_canonical", "No distributed cache may become canonical action truth.")
    if topology_tier != "local_development" and storage_backend != "postgresql":
        raise ProductizationContractError("postgresql_required_for_named_production_topology", "Team and enterprise topologies require PostgreSQL.")
    required_workers = {
        "proposal_admission_recovery",
        "outbox_publication",
        "dispatch",
        "readback",
        "obligation_timer",
        "settlement",
        "compensation",
        "connector_health",
        "safety_case_reevaluation",
        "audit_export",
    }
    configured = set(_required_identifier({"value": item}, "value") for item in _list(payload.get("workers")))
    missing = sorted(required_workers - configured)
    if missing:
        raise ProductizationContractError("worker_required", f"Missing workers: {', '.join(missing)}.")
    if not bool(payload.get("lease_heartbeat_supported")):
        raise ProductizationContractError("worker_lease_required", "Workers require durable leases and heartbeat.")
    normalized = {
        "schema_version": WORKER_TOPOLOGY_CONTRACT_SCHEMA_VERSION,
        "topology_id": topology_id,
        "topology_tier": topology_tier,
        "storage_backend": storage_backend,
        "workers": sorted(configured),
        "lease_heartbeat_supported": True,
        "otel_trace_linkage_supported": bool(payload.get("otel_trace_linkage_supported", False)),
        "backup_restore_drill_required": topology_tier != "local_development",
        "production_supported": topology_tier in {"team", "enterprise"}
        and storage_backend == "postgresql"
        and bool(payload.get("external_identity_required", True)),
    }
    normalized["worker_topology_hash"] = sha256_payload(normalized)
    return normalized


def validate_api_v2_command_shadow_v1(payload: Mapping[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    descriptor = payload.get("command_descriptor")
    if not isinstance(descriptor, Mapping):
        errors.append("command_descriptor_required")
        descriptor = {}
    descriptor_hash = _text(payload.get("command_descriptor_hash"))
    if descriptor_hash != sha256_payload(descriptor):
        errors.append("command_descriptor_hash_mismatch")
    for field in ("tenant_id", "action_id", "command", "idempotency_key", "policy_revision_hash"):
        if not _text(payload.get(field)):
            errors.append(f"{field}_required")
    if not bool(payload.get("server_trusted_identity")):
        errors.append("server_trusted_identity_required")
    if _text(payload.get("expected_state")) == "":
        errors.append("expected_state_required")
    try:
        if int(payload.get("expected_state_version")) < 0:
            raise ValueError
    except Exception:
        errors.append("expected_state_version_required")
    result = {
        "schema_version": API_V2_COMMAND_SHADOW_SCHEMA_VERSION,
        "valid": not errors,
        "validation_errors": sorted(set(errors)),
        "dispatch_allowed": False,
        "canonical_action_state_mutated": False,
        "durable_command_journal_required": True,
        "request_local_recovery_allowed": False,
    }
    result["shadow_hash"] = sha256_payload(result)
    return result


def compile_sdk_adapter_contract_v1(payload: Mapping[str, Any]) -> dict[str, Any]:
    if _text(payload.get("schema_version")) != SDK_ADAPTER_CONTRACT_SCHEMA_VERSION:
        raise ProductizationContractError("sdk_adapter_schema_version_mismatch", "Unsupported SDK adapter schema.")
    adapter_id = _required_identifier(payload, "adapter_id")
    adapter_kind = _text(payload.get("adapter_kind"))
    if adapter_kind not in {"python", "http", "webhook", "mcp", "langgraph", "openai_agents", "connector_sdk", "policy_sdk"}:
        raise ProductizationContractError("sdk_adapter_kind_unsupported", "SDK adapter kind is unsupported.")
    capabilities = set(_text(item) for item in _list(payload.get("capabilities")))
    if capabilities - {"propose_only", "read_only", "validate_contracts", "receive_webhook"}:
        raise ProductizationContractError("agent_receives_writer_capability", "External adapters may not receive writer capability.")
    imports = tuple(_text(item) for item in _list(payload.get("sample_imports")))
    if any(item.startswith("core.universal.agent_os") for item in imports):
        raise ProductizationContractError("external_sample_imports_internal_kernel", "External samples must not import internal kernel modules.")
    if bool(payload.get("connector_self_certifies")):
        raise ProductizationContractError("connector_self_certifies", "Connectors cannot self-certify.")
    normalized = {
        "schema_version": SDK_ADAPTER_CONTRACT_SCHEMA_VERSION,
        "adapter_id": adapter_id,
        "adapter_kind": adapter_kind,
        "capabilities": sorted(capabilities),
        "sample_imports": list(imports),
        "kernel_writer_available": False,
        "conformance_cli_required": bool(payload.get("conformance_cli_required", True)),
    }
    normalized["sdk_adapter_hash"] = sha256_payload(normalized)
    return normalized


def compile_workflow_pack_qualification_v1(payload: Mapping[str, Any]) -> dict[str, Any]:
    if _text(payload.get("schema_version")) != WORKFLOW_PACK_QUALIFICATION_SCHEMA_VERSION:
        raise ProductizationContractError("qualification_schema_version_mismatch", "Unsupported workflow-pack qualification schema.")
    pack_id = _required_identifier(payload, "workflow_pack_id")
    tier = _text(payload.get("qualification_tier"))
    if tier not in {"development", "simulated", "external_sandbox", "customer_pilot", "production_certified_for_named_scope"}:
        raise ProductizationContractError("qualification_tier_unknown", "Unknown qualification tier.")
    if pack_id == "utility_switching_assurance" and tier not in {"development", "simulated"}:
        raise ProductizationContractError("no_external_sandbox_for_utility_switching", "Utility switching remains simulated or shadow until independently governed sandbox exists.")
    exact_scope = payload.get("exact_scope")
    if not isinstance(exact_scope, Mapping) or not exact_scope:
        raise ProductizationContractError("qualification_scope_required", "Qualification requires exact scope.")
    if tier in {"external_sandbox", "customer_pilot", "production_certified_for_named_scope"}:
        for field in ("sandbox_effect_proof_hash", "source_readback_hash", "duplicate_retry_hash"):
            if not _text(payload.get(field)).startswith("sha256:"):
                raise ProductizationContractError(f"{field}_required", f"{tier} qualification requires {field}.")
    if tier == "production_certified_for_named_scope" and not (
        _text(payload.get("customer_pilot_receipt_hash")).startswith("sha256:")
        and _text(payload.get("security_review_receipt_hash")).startswith("sha256:")
    ):
        raise ProductizationContractError("production_certification_evidence_required", "Production certification needs pilot and security-review receipts.")
    normalized = {
        "schema_version": WORKFLOW_PACK_QUALIFICATION_SCHEMA_VERSION,
        "workflow_pack_id": pack_id,
        "qualification_tier": tier,
        "exact_scope": dict(json.loads(canonical_json(exact_scope))),
        "external_sandbox_proven": tier in {"external_sandbox", "customer_pilot", "production_certified_for_named_scope"},
        "generic_cross_domain_claim": False,
    }
    normalized["qualification_hash"] = sha256_payload(normalized)
    return normalized


def compile_console_migration_stage_v1(payload: Mapping[str, Any]) -> dict[str, Any]:
    if _text(payload.get("schema_version")) != CONSOLE_MIGRATION_STAGE_SCHEMA_VERSION:
        raise ProductizationContractError("console_migration_schema_version_mismatch", "Unsupported console migration schema.")
    stage = _text(payload.get("stage"))
    if stage not in {"C0", "C1", "C2", "C3", "C4", "C5", "C6", "C7"}:
        raise ProductizationContractError("console_migration_stage_unknown", "Unknown console migration stage.")
    deletion_requested = bool(payload.get("deletion_requested"))
    if deletion_requested and stage != "C7":
        raise ProductizationContractError("old_route_deleted_without_removal_authority", "Old console deletion requires C7 path-specific authority.")
    if stage == "C6" and int(payload.get("meaningful_epoch_count") or 0) < 2:
        raise ProductizationContractError("console_cutover_epochs_required", "Default cutover requires two meaningful epochs.")
    if stage == "C7" and not (
        _text(payload.get("exact_path")) and _text(payload.get("removal_authority_hash")).startswith("sha256:")
    ):
        raise ProductizationContractError("path_specific_removal_authority_required", "C7 requires exact path and removal authority.")
    normalized = {
        "schema_version": CONSOLE_MIGRATION_STAGE_SCHEMA_VERSION,
        "stage": stage,
        "console_current_preserved": bool(payload.get("console_current_preserved", True)),
        "console_next_path": "/console-next",
        "default_console_cutover_allowed": stage in {"C6", "C7"} and int(payload.get("meaningful_epoch_count") or 0) >= 2,
        "deletion_requested": deletion_requested,
        "deletion_allowed": deletion_requested and stage == "C7",
    }
    normalized["migration_stage_hash"] = sha256_payload(normalized)
    return normalized


def validate_release_qualification_scope_v1(payload: Mapping[str, Any]) -> dict[str, Any]:
    external_claims = tuple(_text(item) for item in _list(payload.get("external_claims")))
    unsupported = sorted(
        set(external_claims)
        & {
            "third_party_security_audit",
            "real_customer_pilot",
            "production_compliance_certification",
            "universal_connector_certification",
        }
    )
    required_local = {
        "clean_build",
        "api_contract_suite",
        "console_e2e",
        "current_head_regression",
        "security_tenancy_campaign",
        "deterministic_closeout",
    }
    passed_local = set(_text(item) for item in _list(payload.get("passed_local_gates")))
    missing_local = sorted(required_local - passed_local)
    result = {
        "schema_version": RELEASE_QUALIFICATION_SCOPE_SCHEMA_VERSION,
        "locally_qualified": not missing_local,
        "full_enterprise_claim_allowed": not missing_local and not unsupported and int(payload.get("meaningful_epoch_count") or 0) >= 2,
        "missing_local_gates": missing_local,
        "unsupported_external_claims": unsupported,
        "meaningful_epoch_count": int(payload.get("meaningful_epoch_count") or 0),
    }
    result["qualification_scope_hash"] = sha256_payload(result)
    return result


def default_productization_operating_model_v1() -> dict[str, Any]:
    """Deterministic repo-local product model covering Workstreams 4-18.

    This is not an external certification. It gives API v2 and console-next a
    stable, read-only representation of the planes that are implemented locally
    and the exact claims that remain blocked until deployment/customer evidence
    exists.
    """
    all_workers = [
        "proposal_admission_recovery",
        "outbox_publication",
        "dispatch",
        "readback",
        "obligation_timer",
        "settlement",
        "compensation",
        "connector_health",
        "safety_case_reevaluation",
        "audit_export",
    ]
    model = {
        "schema_version": "yuvin.productization_operating_model.v1",
        "policy_ir": compile_policy_ir_v1(
            {
                "schema_version": POLICY_IR_SCHEMA_VERSION,
                "tenant_id": "tenant-template",
                "environment": "sandbox",
                "policy_id": "stripe_refund_limits",
                "revision_id": "template-001",
                "source_kind": "guided",
                "rules": [
                    {
                        "rule_id": "refund_amount_limit",
                        "kind": "amount_limit",
                        "decision": "require_approval",
                        "currency": "usd",
                        "max_amount_minor": 5000,
                        "required_roles": ["refund_approver"],
                    }
                ],
            }
        ),
        "approval_route": compile_approval_route_v1(
            {
                "schema_version": APPROVAL_ROUTE_SCHEMA_VERSION,
                "tenant_id": "tenant-template",
                "environment": "sandbox",
                "approval_route_id": "refund_four_eyes",
                "revision_id": "template-001",
                "stages": [
                    {
                        "stage_id": "support_finance",
                        "required_roles": ["support_lead", "finance_approver"],
                        "quorum": 1,
                        "self_approval_allowed": False,
                    }
                ],
            }
        ),
        "identity_contract": compile_identity_provider_contract_v1(
            {
                "schema_version": IDENTITY_PROVIDER_CONTRACT_SCHEMA_VERSION,
                "tenant_id": "tenant-template",
                "environment": "sandbox",
                "identity_provider_id": "oidc_jwks_template",
                "mode": "oidc_jwks",
                "production_mode": True,
                "issuer": "https://idp.example.invalid/",
                "audience": "yuvin-console",
                "jwks_url": "https://idp.example.invalid/.well-known/jwks.json",
                "group_role_mapping": {"refund-approvers": "refund_approver"},
                "session_revocation_supported": True,
                "step_up_supported": True,
                "workload_identity_supported": True,
            }
        ),
        "evidence_source_contract": compile_evidence_source_contract_v1(
            {
                "schema_version": EVIDENCE_SOURCE_CONTRACT_SCHEMA_VERSION,
                "tenant_id": "tenant-template",
                "environment": "sandbox",
                "evidence_source_id": "stripe_refund_source",
                "connector_id": "stripe",
                "adapter_build": "stripe_source_adapter_v1",
                "trusted_writer": "connector_owned:stripe",
                "freshness_seconds": 300,
                "allowed_fields": ["payment_intent", "refund_id", "amount_minor", "currency", "refundable_minor"],
            }
        ),
        "outcome_verification_contract": compile_outcome_verification_contract_v1(
            {
                "schema_version": OUTCOME_VERIFICATION_CONTRACT_SCHEMA_VERSION,
                "tenant_id": "tenant-template",
                "environment": "sandbox",
                "outcome_verification_id": "stripe_refund_readback",
                "authoritative_source_id": "stripe_refund_source",
                "identity_bindings": ["payment_intent", "refund_id"],
                "max_clock_skew_seconds": 120,
                "independent_source_required": True,
                "verified_on_connector_response": False,
            }
        ),
        "worker_topology": compile_worker_topology_contract_v1(
            {
                "schema_version": WORKER_TOPOLOGY_CONTRACT_SCHEMA_VERSION,
                "topology_id": "team_postgresql_reference",
                "topology_tier": "team",
                "storage_backend": "postgresql",
                "workers": all_workers,
                "lease_heartbeat_supported": True,
                "otel_trace_linkage_supported": True,
                "external_identity_required": True,
            }
        ),
        "api_v2_command_shadow": validate_api_v2_command_shadow_v1(
            {
                "tenant_id": "tenant-template",
                "action_id": "action-template",
                "command": "approve",
                "expected_state": "PENDING_APPROVAL",
                "expected_state_version": 1,
                "idempotency_key": "shadow-template-001",
                "policy_revision_hash": "sha256:policytemplate",
                "server_trusted_identity": True,
                "command_descriptor": {"command": "approve", "action_id": "action-template"},
                "command_descriptor_hash": sha256_payload({"command": "approve", "action_id": "action-template"}),
            }
        ),
        "sdk_adapters": [
            compile_sdk_adapter_contract_v1(
                {
                    "schema_version": SDK_ADAPTER_CONTRACT_SCHEMA_VERSION,
                    "adapter_id": "python_proposal_sdk",
                    "adapter_kind": "python",
                    "capabilities": ["propose_only", "read_only", "validate_contracts"],
                    "sample_imports": ["yuvin.proposals"],
                }
            ),
            compile_sdk_adapter_contract_v1(
                {
                    "schema_version": SDK_ADAPTER_CONTRACT_SCHEMA_VERSION,
                    "adapter_id": "mcp_tool_adapter",
                    "adapter_kind": "mcp",
                    "capabilities": ["propose_only", "read_only"],
                    "sample_imports": ["yuvin.proposals"],
                }
            ),
        ],
        "workflow_pack_qualifications": [
            compile_workflow_pack_qualification_v1(
                {
                    "schema_version": WORKFLOW_PACK_QUALIFICATION_SCHEMA_VERSION,
                    "workflow_pack_id": "github_deployment_assurance",
                    "qualification_tier": "simulated",
                    "exact_scope": {"connector": "github", "environment": "sandbox", "action": "merge_pull_request"},
                }
            ),
            compile_workflow_pack_qualification_v1(
                {
                    "schema_version": WORKFLOW_PACK_QUALIFICATION_SCHEMA_VERSION,
                    "workflow_pack_id": "stripe_refund_operations",
                    "qualification_tier": "simulated",
                    "exact_scope": {"connector": "stripe", "environment": "test", "action": "issue_refund"},
                }
            ),
        ],
        "console_migration": compile_console_migration_stage_v1(
            {
                "schema_version": CONSOLE_MIGRATION_STAGE_SCHEMA_VERSION,
                "stage": "C3",
                "console_current_preserved": True,
                "meaningful_epoch_count": 0,
                "deletion_requested": False,
            }
        ),
        "release_qualification": validate_release_qualification_scope_v1(
            {
                "passed_local_gates": [
                    "clean_build",
                    "api_contract_suite",
                    "console_e2e",
                    "current_head_regression",
                    "security_tenancy_campaign",
                    "deterministic_closeout",
                ],
                "meaningful_epoch_count": 0,
                "external_claims": [],
            }
        ),
    }
    model["implementation_matrix"] = productization_plan_implementation_matrix_v1()
    model["operating_model_hash"] = sha256_payload(model)
    return model


def productization_plan_implementation_matrix_v1() -> list[dict[str, Any]]:
    rows = [
        (0, "admission_baseline", "implemented", "console route inventory and no-deletion authority"),
        (1, "product_language_case_projections", "implemented", "ActionCaseProjectionV1 and InterventionCaseV1"),
        (2, "durable_workflow_pack_registry", "implemented", "immutable SQLite workflow-pack registry"),
        (3, "connector_authority_consolidation", "implemented", "durable ConnectorBundleV1 registry and migration inputs"),
        (4, "policy_plane", "implemented_local_contracts", "PolicyIRV1 compiler, simulator, and fail-closed validators"),
        (5, "approval_routes", "implemented_local_contracts", "ApprovalRouteV1 route compiler and maker-checker validation"),
        (6, "enterprise_identity", "implemented_contracts_external_provider_required", "OIDC/JWKS contract validates config; real IdP required in deployment"),
        (7, "trusted_evidence_outcome_verification", "implemented_contracts_external_source_required", "trusted source and source-bound outcome contracts"),
        (8, "durable_workers_postgresql", "implemented_contracts_external_runtime_required", "PostgreSQL worker topology contract and local validators"),
        (9, "safety_case_readiness", "implemented", "SafetyCaseGraphV1 compiler and readiness projection"),
        (10, "api_v2", "implemented_read_and_shadow", "read-only product API and command-shadow contract validation"),
        (11, "design_system_console_shell", "implemented_local_ui", "console-next shell, tokens, tests, and bundle evidence"),
        (12, "onboarding_workflow_activation", "implemented_readiness_flow", "read-only activation workflow and safety-case DAG"),
        (13, "home_work_queue", "implemented", "canonical home posture and work queue projection"),
        (14, "primary_product_screens", "implemented_read_only", "action, guardrail, integration, audit, operations, developer summaries"),
        (15, "sdks_adapter_kits", "implemented_contracts", "proposal SDK and adapter conformance contracts"),
        (16, "certified_workflow_packs", "implemented_simulated_scope", "pack qualification scopes; external sandbox claims blocked"),
        (17, "console_migration_retirement", "implemented_shadow_stage_only", "C3 shadow evidence; C6/C7 blocked until epochs/removal authority"),
        (18, "release_qualification", "implemented_local_closeout_scope", "deterministic local closeout; external certification not claimed"),
    ]
    return [
        {
            "workstream": number,
            "workstream_id": workstream_id,
            "repo_status": status,
            "evidence_summary": summary,
        }
        for number, workstream_id, status, summary in rows
    ]


def _sample_pack(workflow_id: str, display_name: str, connector_id: str, action_kind: str) -> dict[str, Any]:
    return {
        "schema_version": WORKFLOW_PACK_SCHEMA_VERSION,
        "workflow_id": workflow_id,
        "display_name": display_name,
        "action_kinds": [action_kind],
        "activation_status": "template_only",
        "connector_id": connector_id,
        "plain_reason": "Template is not active until tenant scope, evidence, policy, approval, and readback are configured.",
    }


def _catalog_pack(*, pack_id: str, title: str, domain: str, connector_id: str, action_kind: str) -> dict[str, Any]:
    return {
        "schema_version": WORKFLOW_PACK_SCHEMA_VERSION,
        "pack_id": pack_id,
        "workflow_id": pack_id,
        "title": title,
        "display_name": title,
        "domain": domain,
        "connector_id": connector_id,
        "action_kinds": [action_kind],
        "qualification_tier": "template",
        "activation_status": "blocked_until_tenant_safety_case",
        "activation_allowed": False,
        "reason_codes": [
            "tenant_scope_missing",
            "trusted_evidence_source_missing",
            "outcome_verification_not_proven",
        ],
    }


def _catalog_safety_case(pack: Mapping[str, Any]) -> dict[str, Any]:
    pack_id = str(pack.get("pack_id") or pack.get("workflow_id") or "")
    node_specs = (
        ("identity", "Identity provider", "identity_provider_missing"),
        ("policy", "Guardrail policy", "tenant_policy_not_activated"),
        ("approval", "Approval route", "approval_route_not_activated"),
        ("connector", "Connector bundle", "connector_not_certified_for_tenant"),
        ("evidence", "Trusted evidence", "trusted_evidence_source_missing"),
        ("readback", "Outcome readback", "outcome_verification_not_proven"),
        ("workers", "Durable workers", "worker_readiness_unproven"),
    )
    nodes = [
        {
            "node_id": f"{pack_id}.{node_type}",
            "node_type": node_type,
            "title": title,
            "status": "blocked",
            "required": True,
            "remediation": f"Configure and verify {title.lower()} for {pack_id}.",
            "reason_codes": [reason_code],
        }
        for node_type, title, reason_code in node_specs
    ]
    return {
        "schema_version": SAFETY_CASE_SCHEMA_VERSION,
        "safety_case_id": f"{pack_id}.safety_case",
        "workflow_pack_id": pack_id,
        "status": "blocked",
        "activation_allowed": False,
        "nodes": nodes,
        "reason_codes": sorted({code for node in nodes for code in node["reason_codes"]}),
    }


def _required_scope(payload: Mapping[str, Any], field: str) -> str:
    value = _text(payload.get(field))
    if not value:
        raise ProductizationContractError(f"{field}_required", f"{field} is required.")
    if value in {"*", "all", "any"} or "," in value:
        raise ProductizationContractError("scope_widening", f"{field} cannot widen scope.")
    return value


def _required_identifier(payload: Mapping[str, Any], field: str) -> str:
    value = _text(payload.get(field))
    if not value:
        raise ProductizationContractError(f"{field}_required", f"{field} is required.")
    if any(ch.isspace() for ch in value) or value in {"*", "all", "any"}:
        raise ProductizationContractError("invalid_identifier", f"{field} is not a safe identifier.")
    return value


def _normalize_mapping(value: Any, field: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise ProductizationContractError(f"{field}_required", f"{field} must be an object.")
    normalized = dict(value)
    if any(str(key).lower() in {"secret", "credential", "api_key", "token"} for key in normalized):
        raise ProductizationContractError("secret_in_product_contract", f"{field} contains a credential-like field.")
    return json.loads(canonical_json(normalized))


def _normalize_dependency(dep: Any, *, dependency_hashes: Mapping[str, str]) -> dict[str, str]:
    if not isinstance(dep, Mapping):
        raise ProductizationContractError("invalid_dependency", "Dependency must be an object.")
    kind = _required_identifier(dep, "kind")
    dep_id = _required_identifier(dep, "id")
    dep_hash = _text(dep.get("hash"))
    if not dep_hash.startswith("sha256:"):
        raise ProductizationContractError("invalid_dependency_hash", "Dependency hash must be sha256-bound.")
    ref = f"{kind}:{dep_id}"
    known_hash = _text(dependency_hashes.get(ref))
    if not known_hash:
        raise ProductizationContractError("missing_dependency", f"Missing dependency {ref}.")
    if known_hash != dep_hash:
        raise ProductizationContractError("stale_dependency", f"Dependency {ref} does not match the trusted hash.")
    return {"kind": kind, "id": dep_id, "hash": dep_hash}


def _dependency_ref(dep: Mapping[str, Any]) -> str:
    return f"{_text(dep.get('kind'))}:{_text(dep.get('id'))}"


def _validate_policy_bounds(normalized: Mapping[str, Any]) -> None:
    guardrail = normalized.get("guardrail_bundle") or {}
    for rule in guardrail.get("rules") or ():
        if not isinstance(rule, Mapping):
            raise ProductizationContractError("invalid_policy_rule", "Policy rules must be objects.")
        if _text(rule.get("kind")) == "amount_limit":
            if not _text(rule.get("currency")):
                raise ProductizationContractError("missing_numeric_bound", "Amount-limit rule requires currency.")
            try:
                if int(rule.get("max_amount_minor")) <= 0:
                    raise ValueError
            except Exception as exc:
                raise ProductizationContractError(
                    "missing_numeric_bound",
                    "Amount-limit rule requires a positive max_amount_minor.",
                ) from exc


def _node_from_status(
    *,
    node_id: str,
    category: str,
    dependency_hash: str,
    status_payload: Mapping[str, Any] | None,
    remediation: str = "",
) -> SafetyCaseNodeV1:
    status = _text((status_payload or {}).get("status")) or "missing"
    if status != "ready":
        reason = _text((status_payload or {}).get("reason")) or "Required product dependency is not ready."
        if not remediation:
            parts = node_id.split(":", 1)
            remediation = (
                f"Configure and verify {parts[0].replace('_', ' ')} {parts[1]}."
                if len(parts) == 2
                else "Configure and verify this dependency."
            )
        return SafetyCaseNodeV1(
            node_id=node_id,
            category=category,
            status=status,
            required=True,
            reason=reason,
            remediation=remediation,
            dependency_hash=dependency_hash,
        )
    return SafetyCaseNodeV1(
        node_id=node_id,
        category=category,
        status="ready",
        required=True,
        reason=_text((status_payload or {}).get("reason")) or "Dependency is ready.",
        remediation="",
        dependency_hash=dependency_hash,
    )


__all__ = [
    "ACTIVATION_RECEIPT_SCHEMA_VERSION",
    "API_V2_COMMAND_SHADOW_SCHEMA_VERSION",
    "APPROVAL_ROUTE_SCHEMA_VERSION",
    "CompiledWorkflowPackV1",
    "CONSOLE_MIGRATION_STAGE_SCHEMA_VERSION",
    "EVIDENCE_SOURCE_CONTRACT_SCHEMA_VERSION",
    "IDENTITY_PROVIDER_CONTRACT_SCHEMA_VERSION",
    "OUTCOME_VERIFICATION_CONTRACT_SCHEMA_VERSION",
    "POLICY_IR_SCHEMA_VERSION",
    "ProductizationContractError",
    "PRODUCTIZATION_REGISTRY_SCHEMA_VERSION",
    "RELEASE_QUALIFICATION_SCOPE_SCHEMA_VERSION",
    "SAFETY_CASE_SCHEMA_VERSION",
    "SDK_ADAPTER_CONTRACT_SCHEMA_VERSION",
    "SafetyCaseGraphV1",
    "SafetyCaseNodeV1",
    "SQLiteProductizationRegistry",
    "WORKER_TOPOLOGY_CONTRACT_SCHEMA_VERSION",
    "WORKFLOW_PACK_SCHEMA_VERSION",
    "WORKFLOW_PACK_QUALIFICATION_SCHEMA_VERSION",
    "WorkflowPackActivationReceiptV1",
    "YuvinProductizationService",
    "catalog_index",
    "canonical_json",
    "compile_approval_route_v1",
    "compile_console_migration_stage_v1",
    "compile_evidence_source_contract_v1",
    "compile_identity_provider_contract_v1",
    "compile_outcome_verification_contract_v1",
    "compile_policy_ir_v1",
    "compile_safety_case_graph",
    "compile_sdk_adapter_contract_v1",
    "compile_worker_topology_contract_v1",
    "compile_workflow_pack_qualification_v1",
    "default_productization_catalog",
    "default_productization_operating_model_v1",
    "normalize_workflow_pack",
    "productization_plan_implementation_matrix_v1",
    "productization_readiness_summary",
    "sample_workflow_packs_v1",
    "simulate_policy_ir_v1",
    "sha256_payload",
    "validate_api_v2_command_shadow_v1",
    "validate_release_qualification_scope_v1",
]
