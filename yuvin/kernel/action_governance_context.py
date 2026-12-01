"""Trusted governance-context selection for canonical action authority.

The proposing agent never selects its workflow, policy, approval route,
connector release, or connection binding.  This module resolves those facts
from explicit tenant-scoped bindings and immutable active registries.
"""
from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping, Protocol

from yuvin.kernel.action_authority_closure import (
    ApprovalRouteStepV2,
    CanonicalAuthorityClosureService,
)
from yuvin.kernel.action_authority_contracts import (
    GovernanceContextSnapshotV2,
    PolicyDecisionReceiptV2,
)
from yuvin.kernel.action_authority_store import SQLiteActionAuthorityStore
from yuvin.kernel.action_proposal_intake_contracts import (
    CanonicalProposalEnvelopeV1,
    canonical_json,
    sha256_payload,
)
from yuvin.kernel.action_read_models import ActionDescriptor, canonical_payload_hash
from yuvin.kernel.action_transition_service import StoredActionRecord
from yuvin.kernel.connector_consequence_profiles import (
    derive_external_effect_id,
)
from yuvin.kernel.product_trust_contracts import (
    ApprovalRouteV1,
    PolicyIRV1,
    SQLiteProductTrustRegistry,
    evaluate_policy_v1,
)


GOVERNANCE_ACTION_BINDING_SCHEMA_VERSION = "yuvin.governance_action_binding.v1"
GOVERNANCE_CONTEXT_COMPILER_BUILD = "yuvin.governance_context_compiler.v2"
INTERNAL_CONFIGURATION_CONNECTOR_ID = "yuvin.configuration"
INTERNAL_CONFIGURATION_CONNECTOR_RELEASE_ID = "yuvin.configuration.v1"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _required(value: Any, name: str) -> str:
    text = str(value or "").strip()
    if not text:
        raise ValueError(f"{name}_required")
    return text


def _is_internal_configuration_context(context: GovernanceContextSnapshotV2) -> bool:
    return (
        context.connector_id == INTERNAL_CONFIGURATION_CONNECTOR_ID
        and context.connector_release_id == INTERNAL_CONFIGURATION_CONNECTOR_RELEASE_ID
        and context.action_type.startswith("configuration.")
    )


@dataclass(frozen=True)
class GovernanceActionBindingV1:
    tenant_id: str
    environment: str
    scope_id: str
    connector_id: str
    action_type: str
    workflow_id: str
    workflow_revision_id: str
    policy_id: str
    approval_route_id: str
    connection_binding_hash: str
    activated_by: str
    activated_at: str
    binding_hash: str
    schema_version: str = GOVERNANCE_ACTION_BINDING_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.schema_version != GOVERNANCE_ACTION_BINDING_SCHEMA_VERSION:
            raise ValueError("governance_binding_schema_version_mismatch")
        for name in (
            "tenant_id",
            "environment",
            "scope_id",
            "connector_id",
            "action_type",
            "workflow_id",
            "workflow_revision_id",
            "policy_id",
            "approval_route_id",
            "activated_by",
            "activated_at",
        ):
            object.__setattr__(self, name, _required(getattr(self, name), name))
        connection_hash = _required(self.connection_binding_hash, "connection_binding_hash")
        if not connection_hash.startswith("sha256:"):
            raise ValueError("connection_binding_hash_invalid")
        object.__setattr__(self, "connection_binding_hash", connection_hash)
        expected = sha256_payload(
            {
                key: value
                for key, value in asdict(self).items()
                if key != "binding_hash"
            }
        )
        if str(self.binding_hash or "").strip() != expected:
            raise ValueError("governance_binding_hash_mismatch")

    @classmethod
    def issue(cls, **payload: Any) -> "GovernanceActionBindingV1":
        base = {**payload, "schema_version": GOVERNANCE_ACTION_BINDING_SCHEMA_VERSION}
        base["binding_hash"] = sha256_payload(base)
        return cls(**base)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class SQLiteGovernanceActionBindingStore:
    """Immutable revisions with one exact active binding per action selector."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.path, timeout=30.0)
        connection.row_factory = sqlite3.Row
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
                CREATE TABLE IF NOT EXISTS governance_action_binding_revisions_v1 (
                    tenant_id TEXT NOT NULL,
                    environment TEXT NOT NULL,
                    scope_id TEXT NOT NULL,
                    connector_id TEXT NOT NULL,
                    action_type TEXT NOT NULL,
                    binding_hash TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    PRIMARY KEY (
                        tenant_id, environment, scope_id, connector_id,
                        action_type, binding_hash
                    )
                );
                CREATE TABLE IF NOT EXISTS governance_action_binding_active_v1 (
                    tenant_id TEXT NOT NULL,
                    environment TEXT NOT NULL,
                    scope_id TEXT NOT NULL,
                    connector_id TEXT NOT NULL,
                    action_type TEXT NOT NULL,
                    binding_hash TEXT NOT NULL,
                    PRIMARY KEY (
                        tenant_id, environment, scope_id, connector_id,
                        action_type
                    )
                );
                """
            )

    def activate(self, binding: GovernanceActionBindingV1) -> GovernanceActionBindingV1:
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            selector = (
                binding.tenant_id,
                binding.environment,
                binding.scope_id,
                binding.connector_id,
                binding.action_type,
            )
            existing = connection.execute(
                """
                SELECT payload_json FROM governance_action_binding_revisions_v1
                 WHERE tenant_id = ? AND environment = ? AND scope_id = ?
                   AND connector_id = ? AND action_type = ? AND binding_hash = ?
                """,
                (*selector, binding.binding_hash),
            ).fetchone()
            if existing is not None:
                stored = GovernanceActionBindingV1(**json.loads(str(existing["payload_json"])))
                if stored != binding:
                    raise ValueError("governance_binding_identity_drift")
            else:
                connection.execute(
                    """
                    INSERT INTO governance_action_binding_revisions_v1 (
                        tenant_id, environment, scope_id, connector_id,
                        action_type, binding_hash, payload_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (*selector, binding.binding_hash, canonical_json(binding.to_dict())),
                )
            connection.execute(
                """
                INSERT INTO governance_action_binding_active_v1 (
                    tenant_id, environment, scope_id, connector_id,
                    action_type, binding_hash
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(tenant_id, environment, scope_id, connector_id, action_type)
                DO UPDATE SET binding_hash = excluded.binding_hash
                """,
                (*selector, binding.binding_hash),
            )
        return binding

    def resolve(
        self,
        *,
        tenant_id: str,
        environment: str,
        scope_id: str,
        connector_id: str,
        action_type: str,
    ) -> GovernanceActionBindingV1:
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT revision.payload_json
                  FROM governance_action_binding_active_v1 active
                  JOIN governance_action_binding_revisions_v1 revision
                    ON revision.tenant_id = active.tenant_id
                   AND revision.environment = active.environment
                   AND revision.scope_id = active.scope_id
                   AND revision.connector_id = active.connector_id
                   AND revision.action_type = active.action_type
                   AND revision.binding_hash = active.binding_hash
                 WHERE active.tenant_id = ? AND active.environment = ?
                   AND active.scope_id = ? AND active.connector_id = ?
                   AND active.action_type = ?
                """,
                (
                    str(tenant_id or "").strip(),
                    str(environment or "").strip(),
                    str(scope_id or "").strip(),
                    str(connector_id or "").strip(),
                    str(action_type or "").strip(),
                ),
            ).fetchone()
        if row is None:
            raise ValueError("governance_binding_missing")
        return GovernanceActionBindingV1(**json.loads(str(row["payload_json"])))

    def active_count(self) -> int:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT COUNT(*) AS count FROM governance_action_binding_active_v1"
            ).fetchone()
        return int(row["count"])


class ProposalEnvelopeStore(Protocol):
    def get_envelope_for_action(
        self,
        *,
        tenant_id: str,
        canonical_action_id: str,
    ) -> CanonicalProposalEnvelopeV1: ...


@dataclass(frozen=True)
class CompiledAuthorityContextV2:
    context: GovernanceContextSnapshotV2
    policy: PolicyDecisionReceiptV2
    route: Mapping[str, Any]
    binding: GovernanceActionBindingV1
    connector_qualification: Any | None = None


class GovernanceContextCompilerV2:
    """Compile the exact active governance context from trusted state."""

    def __init__(
        self,
        *,
        binding_store: SQLiteGovernanceActionBindingStore,
        product_trust_registry: SQLiteProductTrustRegistry,
        connector_contract_registry: Any,
        proposal_store: ProposalEnvelopeStore,
        authority_store: SQLiteActionAuthorityStore,
        closure_service: CanonicalAuthorityClosureService,
        environment: str,
        transition_reader: Any | None = None,
        configuration_reconciliation_guard: Any | None = None,
        connection_binding_store: Any | None = None,
        connector_qualification_registry: Any | None = None,
        required_qualification_tier: str = "",
        require_connector_qualification: bool = False,
        clock: Callable[[], datetime] = _now,
    ) -> None:
        self.binding_store = binding_store
        self.product_trust_registry = product_trust_registry
        self.connector_contract_registry = connector_contract_registry
        self.proposal_store = proposal_store
        self.authority_store = authority_store
        self.closure_service = closure_service
        self.environment = _required(environment, "environment")
        self.transition_reader = transition_reader
        self.configuration_reconciliation_guard = configuration_reconciliation_guard
        self.connection_binding_store = connection_binding_store
        self.connector_qualification_registry = (
            connector_qualification_registry
        )
        self.required_qualification_tier = str(
            required_qualification_tier or ""
        ).strip()
        self.require_connector_qualification = bool(
            require_connector_qualification
        )
        self._clock = clock

    def set_configuration_reconciliation_guard(self, guard: Any) -> None:
        if not callable(guard):
            raise ValueError("configuration_reconciliation_guard_not_callable")
        self.configuration_reconciliation_guard = guard

    def set_connector_qualification_authority(
        self,
        *,
        connection_binding_store: Any,
        qualification_registry: Any,
        required_tier: str,
        required: bool,
    ) -> None:
        if not callable(
            getattr(connection_binding_store, "get_by_binding_hash", None)
        ):
            raise ValueError(
                "connector_connection_binding_resolver_not_callable"
            )
        if not callable(
            getattr(qualification_registry, "resolve_required", None)
        ):
            raise ValueError(
                "connector_qualification_resolver_not_callable"
            )
        tier = _required(required_tier, "required_qualification_tier")
        self.connection_binding_store = connection_binding_store
        self.connector_qualification_registry = qualification_registry
        self.required_qualification_tier = tier
        self.require_connector_qualification = bool(required)

    def preflight_connector_qualification(
        self,
        *,
        tenant_id: str,
        scope_id: str,
        connector_contract: Any,
        target: Mapping[str, Any],
        parameters: Mapping[str, Any],
    ) -> Mapping[str, str]:
        """Resolve current named-action authority before proposal persistence."""

        try:
            binding = self.binding_store.resolve(
                tenant_id=tenant_id,
                environment=self.environment,
                scope_id=scope_id,
                connector_id=connector_contract.connector_id,
                action_type=connector_contract.action_type,
            )
        except ValueError:
            if self.require_connector_qualification:
                raise
            return {}
        qualification, connection = self._resolve_connector_qualification(
            tenant_id=tenant_id,
            binding=binding,
            contract=connector_contract,
        )
        if qualification is None or connection is None:
            return {}
        effect_id = derive_external_effect_id(
            qualification.profile,
            external_authority_domain_id=(
                connection.external_authority_domain_id
            ),
            target=target,
            parameters=parameters,
        )
        return {
            "qualification_hash": qualification.qualification_hash,
            "consequence_profile_hash": (
                qualification.profile.content_hash
            ),
            "external_authority_domain_id": (
                connection.external_authority_domain_id
            ),
            "effect_id": effect_id,
        }

    def ensure_for_action(
        self,
        *,
        action: StoredActionRecord,
        descriptor: ActionDescriptor,
        admitted_evidence_refs: tuple[Any, ...] | None = None,
    ) -> CompiledAuthorityContextV2:
        existing_context = self.authority_store.governance_snapshot(
            action.identity.tenant_id,
            action.identity.action_id,
        )
        existing_policy = self.authority_store.policy_decision(
            action.identity.tenant_id,
            action.identity.action_id,
        )
        existing_route = self.authority_store.route(
            action.identity.tenant_id,
            action.identity.action_id,
        )
        if existing_context is not None or existing_policy is not None or existing_route is not None:
            if existing_context is None or existing_policy is None or existing_route is None:
                raise ValueError("authority_context_partial")
            if existing_context.state_version != action.state_version:
                raise ValueError("authority_context_state_version_stale")
            binding = self.binding_store.resolve(
                tenant_id=action.identity.tenant_id,
                environment=existing_context.environment,
                scope_id=action.identity.scope_id,
                connector_id=existing_context.connector_id,
                action_type=action.identity.action_type,
            )
            if (
                self.require_connector_qualification
                and not existing_context.connector_qualification_hash
                and not _is_internal_configuration_context(existing_context)
            ):
                raise ValueError(
                    "authority_context_connector_qualification_missing"
                )
            return CompiledAuthorityContextV2(
                existing_context,
                existing_policy,
                existing_route,
                binding,
            )

        identity = action.identity
        if not descriptor.matches_identity(identity):
            raise ValueError("canonical_descriptor_identity_drift")
        if canonical_payload_hash(descriptor.target) != identity.target_hash:
            raise ValueError("canonical_descriptor_target_hash_drift")
        if canonical_payload_hash(dict(descriptor.parameters)) != identity.parameters_hash:
            raise ValueError("canonical_descriptor_parameters_hash_drift")
        envelope = self.proposal_store.get_envelope_for_action(
            tenant_id=identity.tenant_id,
            canonical_action_id=identity.action_id,
        )
        self._validate_envelope(action=action, descriptor=descriptor, envelope=envelope)
        binding = self.binding_store.resolve(
            tenant_id=identity.tenant_id,
            environment=self.environment,
            scope_id=identity.scope_id,
            connector_id=envelope.connector_id,
            action_type=identity.action_type,
        )
        contract = self.connector_contract_registry.resolve(envelope.connector_id, identity.action_type)
        if (
            contract.contract_hash != envelope.connector_contract_hash
            or contract.connector_spec_hash != envelope.connector_spec_hash
        ):
            raise ValueError("connector_contract_snapshot_drift")
        qualification, connection = self._resolve_connector_qualification(
            tenant_id=identity.tenant_id,
            binding=binding,
            contract=contract,
        )
        policy_record = self._active_contract(
            tenant_id=identity.tenant_id,
            workflow_id=binding.workflow_id,
            contract_kind="policy",
            contract_id=binding.policy_id,
        )
        route_record = self._active_contract(
            tenant_id=identity.tenant_id,
            workflow_id=binding.workflow_id,
            contract_kind="approval_route",
            contract_id=binding.approval_route_id,
        )
        policy_v1 = PolicyIRV1(**dict(policy_record.payload))
        route_v1 = ApprovalRouteV1(**dict(route_record.payload))
        supplied_evidence_refs = (
            tuple(admitted_evidence_refs)
            if admitted_evidence_refs is not None
            else self._admitted_evidence_refs(action)
        )
        if not supplied_evidence_refs:
            raise ValueError("admitted_evidence_missing")
        evidence_refs = tuple(_evidence_ref_payload(value) for value in supplied_evidence_refs)
        evidence_digest = sha256_payload(evidence_refs)
        effect_id = identity.intent_fingerprint
        qualification_fields: dict[str, str] = {}
        if qualification is not None and connection is not None:
            effect_id = derive_external_effect_id(
                qualification.profile,
                external_authority_domain_id=(
                    connection.external_authority_domain_id
                ),
                target=descriptor.target,
                parameters=descriptor.parameters,
            )
            qualification_fields = {
                "external_authority_domain_id": (
                    connection.external_authority_domain_id
                ),
                "connector_qualification_hash": (
                    qualification.qualification_hash
                ),
                "consequence_profile_hash": (
                    qualification.profile.content_hash
                ),
                "required_qualification_tier": (
                    self.required_qualification_tier
                ),
                "connector_implementation_hash": (
                    contract.connector_implementation_hash
                ),
            }
        context = GovernanceContextSnapshotV2.issue(
            tenant_id=identity.tenant_id,
            environment=binding.environment,
            workflow_id=binding.workflow_id,
            workflow_revision_id=binding.workflow_revision_id,
            action_id=identity.action_id,
            proposal_id=identity.proposal_id,
            action_type=identity.action_type,
            effect_id=effect_id,
            operation_id=identity.action_type,
            target_hash=identity.target_hash,
            parameters_hash=identity.parameters_hash,
            connector_id=contract.connector_id,
            connector_release_id=contract.connector_release_id,
            connector_contract_hash=contract.contract_hash,
            connection_binding_hash=binding.connection_binding_hash,
            requester_principal_id=identity.requested_by_principal_id,
            identity_facts_hash=_required(
                envelope.requester_identity_facts_hash,
                "requester_identity_snapshot",
            ),
            evidence_digest=evidence_digest,
            state_version=action.state_version,
            captured_at=_iso(self._clock()),
            **qualification_fields,
        )
        evaluated = evaluate_policy_v1(
            policy_v1,
            {
                "tenant_id": identity.tenant_id,
                "workflow_id": binding.workflow_id,
                "parameters": dict(descriptor.parameters),
                "evidence_categories": list(contract.evidence_requirements),
                "principal_roles": list(envelope.requesting_principal_roles),
            },
        )
        mandate_requirements, exposure_requirements = _authority_requirements(
            policy_v1,
            parameters=dict(descriptor.parameters),
        )
        policy = PolicyDecisionReceiptV2.issue(
            context=context,
            policy_id=policy_v1.policy_id,
            policy_revision_id=policy_v1.revision_id,
            policy_hash=policy_v1.content_hash,
            evaluator_build_hash=sha256_payload({"build": GOVERNANCE_CONTEXT_COMPILER_BUILD}),
            ruleset_hash=sha256_payload(list(policy_v1.rules)),
            decision=evaluated.decision,
            matched_rule_ids=evaluated.matched_rule_ids,
            reason_codes=evaluated.reason_codes,
            approval_route_id=route_v1.route_id if evaluated.decision == "require_approval" else "",
            evaluated_at=_iso(self._clock()),
            max_authorization_lifetime_seconds=_route_max_lifetime(route_v1),
            issuer_key_id="canonical-governance-context-compiler",
            mandate_requirements=mandate_requirements,
            exposure_requirements=exposure_requirements,
        )
        self.authority_store.put_governance_snapshot(context)
        self.authority_store.put_policy_decision(policy)
        if policy.decision == "deny":
            raise ValueError("policy_denied")
        if policy.decision == "require_evidence":
            raise ValueError("policy_evidence_required")
        if policy.decision != "require_approval":
            raise ValueError("policy_decision_not_supported_for_approval")
        route = self.closure_service.configure_route(
            tenant_id=identity.tenant_id,
            action_id=identity.action_id,
            route_id=route_v1.route_id,
            route_revision_id=route_v1.revision_id,
            route_hash=route_v1.content_hash,
            steps=tuple(
                ApprovalRouteStepV2(
                    step_id=str(step["step_id"]),
                    required_roles=tuple(step["required_roles"]),
                    quorum=int(step["quorum"]),
                    self_approval_allowed=bool(step["self_approval_allowed"]),
                    expires_in_seconds=int(step["expires_in_seconds"]),
                )
                for step in route_v1.steps
            ),
        )
        return CompiledAuthorityContextV2(
            context,
            policy,
            route,
            binding,
            qualification,
        )

    def _resolve_connector_qualification(
        self,
        *,
        tenant_id: str,
        binding: GovernanceActionBindingV1,
        contract: Any,
    ) -> tuple[Any | None, Any | None]:
        connection_resolver = getattr(
            self.connection_binding_store,
            "get_by_binding_hash",
            None,
        )
        qualification_resolver = getattr(
            self.connector_qualification_registry,
            "resolve_required",
            None,
        )
        if not callable(connection_resolver) or not callable(
            qualification_resolver
        ):
            if self.require_connector_qualification:
                raise ValueError(
                    "connector_qualification_authority_required"
                )
            return None, None
        try:
            connection = connection_resolver(
                tenant_id=tenant_id,
                binding_hash=binding.connection_binding_hash,
            )
            if (
                str(getattr(connection, "status", "")) != "ready"
                or bool(getattr(connection, "scope_drift", False))
            ):
                raise ValueError("connector_connection_not_ready")
            if (
                str(getattr(connection, "connector_id", ""))
                != contract.connector_id
                or str(
                    getattr(connection, "connector_release_id", "")
                )
                != contract.connector_release_id
            ):
                raise ValueError(
                    "connector_connection_contract_identity_drift"
                )
            qualification = qualification_resolver(
                tenant_id=tenant_id,
                environment_id=self.environment,
                connector_id=contract.connector_id,
                action_type=contract.action_type,
                connector_release_id=contract.connector_release_id,
                action_contract_hash=contract.contract_hash,
                implementation_build_hash=(
                    contract.connector_implementation_hash
                ),
                external_authority_domain_id=(
                    connection.external_authority_domain_id
                ),
                connection_binding_hash=connection.binding_hash,
                required_tier=self.required_qualification_tier,
                now=self._clock(),
            )
        except (KeyError, ValueError):
            if self.require_connector_qualification:
                raise
            return None, None
        return qualification, connection

    def _admitted_evidence_refs(self, action: StoredActionRecord) -> tuple[Any, ...]:
        transitions = getattr(self.transition_reader, "transitions", None)
        if not callable(transitions):
            raise ValueError("admitted_evidence_reader_missing")
        rows = transitions(action.identity.tenant_id, action.identity.action_id)
        refs: list[Any] = []
        for row in rows:
            if str(getattr(getattr(row, "to_state", None), "value", getattr(row, "to_state", ""))) != "EVIDENCE_VERIFIED":
                continue
            refs.extend(getattr(row, "evidence_refs", ()) or ())
        return tuple(refs)

    def _active_contract(
        self,
        *,
        tenant_id: str,
        workflow_id: str,
        contract_kind: str,
        contract_id: str,
    ):
        rows = [
            row
            for row in self.product_trust_registry.list_active(
                tenant_id=tenant_id,
                environment=self.environment,
                contract_kind=contract_kind,
            )
            if row.workflow_id == workflow_id and row.contract_id == contract_id
        ]
        if not rows:
            raise ValueError(f"active_{contract_kind}_missing")
        if len(rows) != 1:
            raise ValueError(f"ambiguous_{contract_kind}_binding")
        selected = rows[0]
        if self.configuration_reconciliation_guard is not None:
            report = self.configuration_reconciliation_guard(
                tenant_id=tenant_id,
                environment=self.environment,
                workflow_id=workflow_id,
                record_type=contract_kind,
                record_id=contract_id,
            )
            if bool(getattr(report, "authorization_blocked", False)):
                raise ValueError("configuration_registry_conflict")
            if str(getattr(report, "status", "")) != "aligned":
                raise ValueError("configuration_registry_projection_incomplete")
            if str(getattr(report, "canonical_content_hash", "")) != selected.content_hash:
                raise ValueError("configuration_registry_canonical_hash_drift")
        return selected

    @staticmethod
    def _validate_envelope(
        *,
        action: StoredActionRecord,
        descriptor: ActionDescriptor,
        envelope: CanonicalProposalEnvelopeV1,
    ) -> None:
        identity = action.identity
        if (
            envelope.tenant_id != identity.tenant_id
            or envelope.canonical_action_id != identity.action_id
            or envelope.canonical_proposal_id != identity.proposal_id
            or envelope.requesting_principal_id != identity.requested_by_principal_id
            or envelope.scope_id != identity.scope_id
            or envelope.action_type != identity.action_type
            or envelope.target_hash != descriptor.target_hash
            or envelope.parameters_hash != descriptor.parameters_hash
            or envelope.intent_fingerprint != identity.intent_fingerprint
        ):
            raise ValueError("proposal_envelope_identity_drift")


def _evidence_ref_payload(value: Any) -> dict[str, str]:
    if isinstance(value, Mapping):
        payload = dict(value)
    elif hasattr(value, "to_dict"):
        payload = dict(value.to_dict())
    else:
        raise ValueError("admitted_evidence_ref_invalid")
    return {
        "artifact_id": _required(payload.get("artifact_id"), "evidence_artifact_id"),
        "content_sha256": _required(payload.get("content_sha256"), "evidence_content_sha256"),
        "source_system": _required(payload.get("source_system"), "evidence_source_system"),
    }


def _route_max_lifetime(route: ApprovalRouteV1) -> int:
    values = [int(step.get("expires_in_seconds") or 0) for step in route.steps]
    if not values or min(values) <= 0:
        raise ValueError("approval_route_expiry_invalid")
    return min(values)


def _authority_requirements(
    policy: PolicyIRV1,
    *,
    parameters: Mapping[str, Any],
) -> tuple[tuple[str, ...], tuple[Mapping[str, Any], ...]]:
    mandates: list[str] = []
    exposures: list[Mapping[str, Any]] = []
    for rule in policy.rules:
        kind = str(rule.get("kind") or "")
        if kind == "mandate_required":
            mandates.append(_required(rule.get("mandate_id"), "mandate_id"))
        elif kind == "aggregate_exposure":
            amount_field = str(rule.get("effect_field") or "amount_minor")
            currency_field = str(rule.get("currency_field") or "currency")
            try:
                amount_minor = int(parameters.get(amount_field))
            except (TypeError, ValueError) as exc:
                raise ValueError("exposure_action_amount_invalid") from exc
            currency = str(parameters.get(currency_field) or "").strip().lower()
            if currency != str(rule.get("currency") or "").strip().lower():
                raise ValueError("exposure_action_currency_mismatch")
            exposures.append(
                {
                    "dimension_id": str(rule["dimension_id"]),
                    "amount_minor": amount_minor,
                    "limit_amount_minor": int(rule["limit_amount_minor"]),
                    "currency": currency,
                    "window_seconds": int(rule["window_seconds"]),
                }
            )
    return (
        tuple(sorted(set(mandates))),
        tuple(sorted(exposures, key=canonical_payload_hash)),
    )


__all__ = [
    "CompiledAuthorityContextV2",
    "GOVERNANCE_ACTION_BINDING_SCHEMA_VERSION",
    "GovernanceActionBindingV1",
    "GovernanceContextCompilerV2",
    "SQLiteGovernanceActionBindingStore",
]
