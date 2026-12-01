"""Secret-free operator proof graph over canonical action authorities."""
from __future__ import annotations

from typing import Any

from yuvin.kernel.action_lifecycle import ActionState, normalize_action_state
from yuvin.kernel.action_proposal_intake_contracts import sha256_payload


def _node(
    *,
    status: str,
    evidence_hash: str = "",
    identity: dict[str, Any] | None = None,
    reason_code: str = "",
    rail: str = "authority",
    verification_level: str = "canonical",
    can_authorize: bool = False,
    can_execute: bool = False,
    satisfies_required_evidence: bool = False,
) -> dict[str, Any]:
    return {
        "status": status,
        "evidence_hash": str(evidence_hash or ""),
        "identity": dict(identity or {}),
        "reason_code": str(reason_code or ""),
        "rail": str(rail),
        "verification_level": str(verification_level),
        "can_authorize": bool(can_authorize),
        "can_execute": bool(can_execute),
        "satisfies_required_evidence": bool(satisfies_required_evidence),
    }


def _record_hash(record: Any, *names: str) -> str:
    for name in names:
        value = getattr(record, name, "")
        if value:
            return str(value)
    return ""


def build_action_operator_proof_graph(
    *,
    view: Any,
    action_store: Any = None,
    authority_store: Any = None,
    closure_evidence_store: Any = None,
    recovery_case_store: Any = None,
    intelligence_bridge: Any = None,
) -> dict[str, Any]:
    identity = view.identity
    tenant_id = identity.tenant_id
    action_id = identity.action_id
    state = normalize_action_state(view.record.state)
    nodes: dict[str, dict[str, Any]] = {}

    def authority(name: str, method_name: str, *hash_names: str) -> Any:
        method = getattr(authority_store, method_name, None)
        record = method(tenant_id, action_id) if callable(method) else None
        nodes[name] = (
            _node(
                status="present",
                evidence_hash=_record_hash(record, *hash_names),
                identity={"schema_version": getattr(record, "schema_version", "")},
            )
            if record is not None
            else _node(status="missing", reason_code=f"{name}_not_recorded")
        )
        return record

    snapshot = authority(
        "governance_snapshot",
        "governance_snapshot",
        "snapshot_hash",
        "content_hash",
    )
    policy = authority(
        "policy_decision",
        "policy_decision",
        "decision_hash",
        "receipt_hash",
        "content_hash",
    )
    route = authority(
        "approval_route_closure",
        "route_closure",
        "closure_hash",
        "content_hash",
    )
    lease = authority(
        "authorization_lease",
        "current_authorization_lease",
        "lease_hash",
        "content_hash",
    )
    list_attestations = getattr(authority_store, "list_attestations", None)
    attestations = (
        tuple(list_attestations(tenant_id, action_id))
        if callable(list_attestations)
        else ()
    )
    nodes["approval_attestations"] = (
        _node(
            status="present",
            evidence_hash=sha256_payload(
                [_record_hash(item, "attestation_hash", "content_hash") for item in attestations]
            ),
            identity={
                "counted_principal_count": len(
                    {
                        str(getattr(item, "principal_id", ""))
                        for item in attestations
                        if str(getattr(item, "decision", "")).lower()
                        in {"approve", "approved", "allow"}
                    }
                ),
                "attestation_count": len(attestations),
            },
        )
        if attestations
        else _node(status="missing", reason_code="approval_attestations_not_recorded")
    )
    revocation_method = getattr(authority_store, "revocation_watermark", None)
    revocation_watermark = (
        int(revocation_method(tenant_id, action_id))
        if callable(revocation_method)
        else 0
    )
    nodes["revocation"] = _node(
        status="clear" if revocation_watermark == 0 else "revoked",
        identity={"watermark": revocation_watermark},
        reason_code=(
            "" if revocation_watermark == 0 else "authority_revocation_recorded"
        ),
    )

    latest_attempt = getattr(action_store, "latest_connector_attempt_for_action_v2", None)
    attempt = (
        latest_attempt(tenant_id, action_id) if callable(latest_attempt) else None
    )
    nodes["connector_attempt"] = (
        _node(
            status=str(attempt.get("dispatch_status") or "present").lower(),
            evidence_hash=str(attempt.get("request_hash") or ""),
            identity={
                "attempt_id": str(attempt.get("attempt_id") or ""),
                "connector_id": str(attempt.get("connector_id") or ""),
                "operation_id": str(attempt.get("operation_id") or ""),
                "state_version": int(attempt.get("action_state_version") or 0),
            },
        )
        if attempt
        else _node(status="missing", reason_code="connector_attempt_not_prepared")
    )
    ownership = None
    current_dispatch = getattr(action_store, "current_dispatch_snapshot_v2", None)
    if attempt and callable(current_dispatch):
        try:
            ownership = current_dispatch(
                tenant_id=tenant_id,
                action_id=action_id,
                attempt_id=str(attempt.get("attempt_id") or ""),
                effect_id=str(attempt.get("effect_id") or ""),
            ).get("ownership")
        except (KeyError, ValueError):
            ownership = None
    nodes["consequence_ownership"] = (
        _node(
            status="owned",
            evidence_hash=sha256_payload(ownership),
            identity={
                "effect_id": str(ownership.get("effect_id") or ""),
                "external_authority_domain_id": str(
                    ownership.get("external_authority_domain_id") or ""
                ),
                "ownership_epoch": int(
                    ownership.get("consequence_ownership_epoch") or 0
                ),
            },
        )
        if ownership
        else _node(status="missing", reason_code="consequence_ownership_not_active")
    )

    latest_observation = getattr(closure_evidence_store, "latest_observation", None)
    observation = (
        latest_observation(tenant_id, action_id)
        if callable(latest_observation)
        else None
    )
    nodes["source_observation"] = (
        _node(
            status="present",
            evidence_hash=_record_hash(observation, "observation_hash"),
            identity={
                "observation_id": str(getattr(observation, "observation_id", "")),
                "source_system": str(getattr(observation, "source_system", "")),
                "source_reader_release_id": str(
                    getattr(observation, "source_reader_release_id", "")
                ),
                "source_version": str(getattr(observation, "source_version", "")),
            },
        )
        if observation is not None
        else _node(status="missing", reason_code="trusted_source_observation_missing")
    )
    latest_dimensions = getattr(closure_evidence_store, "latest_dimensions", None)
    dimensions = (
        latest_dimensions(tenant_id, action_id)
        if callable(latest_dimensions)
        else None
    )
    nodes["closure_dimensions"] = (
        _node(
            status="present",
            evidence_hash=_record_hash(dimensions, "snapshot_hash"),
            identity={
                "dispatch": str(getattr(dimensions, "dispatch_status", "")),
                "reality": str(getattr(dimensions, "reality_status", "")),
                "remedy": str(getattr(dimensions, "remedy_status", "")),
                "obligation": str(getattr(dimensions, "obligation_status", "")),
            },
        )
        if dimensions is not None
        else _node(status="missing", reason_code="closure_dimensions_missing")
    )
    list_recovery = getattr(recovery_case_store, "list_for_action", None)
    recovery_cases = (
        tuple(list_recovery(tenant_id, action_id))
        if callable(list_recovery)
        else ()
    )
    nodes["recovery_case"] = (
        _node(
            status="open",
            evidence_hash=sha256_payload(
                [str(item.get("details_hash") or "") for item in recovery_cases]
            ),
            identity={
                "count": len(recovery_cases),
                "classes": sorted(
                    {str(item.get("recovery_class") or "") for item in recovery_cases}
                ),
                "next_safe_steps": sorted(
                    {str(item.get("next_safe_step") or "") for item in recovery_cases}
                ),
            },
        )
        if recovery_cases
        else _node(status="none", reason_code="")
    )
    list_obligations = getattr(action_store, "action_obligations_for_action_v2", None)
    obligations = (
        tuple(list_obligations(tenant_id, action_id))
        if callable(list_obligations)
        else ()
    )
    nodes["obligations"] = _node(
        status="present" if obligations else "none",
        evidence_hash=sha256_payload(
            [
                {
                    "obligation_id": item.get("obligation_id"),
                    "status": item.get("status"),
                }
                for item in obligations
            ]
        )
        if obligations
        else "",
        identity={
            "count": len(obligations),
            "statuses": sorted(
                {str(item.get("status") or "") for item in obligations}
            ),
        },
    )
    list_compensation = getattr(action_store, "compensation_claims_for_action_v2", None)
    compensation = (
        tuple(list_compensation(tenant_id, action_id))
        if callable(list_compensation)
        else ()
    )
    nodes["compensation"] = _node(
        status="present" if compensation else "none",
        evidence_hash=sha256_payload(
            [
                {
                    "compensation_key": item.get("compensation_key"),
                    "status": item.get("status"),
                    "child_action_id": item.get("child_action_id"),
                }
                for item in compensation
            ]
        )
        if compensation
        else "",
        identity={
            "count": len(compensation),
            "child_action_ids": sorted(
                str(item.get("child_action_id") or "")
                for item in compensation
                if item.get("child_action_id")
            ),
        },
    )

    # Optional intelligence may contribute only the epistemic rail.  The
    # bridge returns secret-free hashes/statuses, and every such node declares
    # that it has no authority or execution power.
    proof_nodes = getattr(intelligence_bridge, "proof_nodes", None)
    if callable(proof_nodes):
        for name, node in sorted(dict(proof_nodes(tenant_id, action_id)).items()):
            safe = dict(node or {})
            nodes[name] = _node(
                status=str(safe.get("status") or "unknown"),
                evidence_hash=str(safe.get("evidence_hash") or ""),
                identity=dict(safe.get("identity") or {}),
                reason_code=str(safe.get("reason_code") or ""),
                rail="epistemic",
                verification_level="advisory",
                can_authorize=False,
                can_execute=False,
                satisfies_required_evidence=False,
            )

    authority_ready = all(
        item is not None for item in (snapshot, policy, route, lease)
    ) and revocation_watermark == 0
    for name in (
        "connector_attempt",
        "consequence_ownership",
        "source_observation",
        "closure_dimensions",
        "recovery_case",
        "obligations",
        "compensation",
    ):
        if name in nodes:
            nodes[name]["rail"] = "reality"
    dispatch_ready = (
        authority_ready
        and ownership is not None
        and attempt is not None
        and state in {ActionState.RESERVED, ActionState.EXECUTING}
    )
    successful = state == ActionState.VERIFIED and observation is not None
    graph: dict[str, Any] = {
        "schema_version": "yuvin.action_operator_proof_graph.v1",
        "tenant_id": tenant_id,
        "action_id": action_id,
        "canonical_state": state.value,
        "canonical_state_version": int(view.record.state_version),
        "authority_ready": authority_ready,
        "dispatch_ready": dispatch_ready,
        "closure_ready": successful,
        "successful": successful,
        "nodes": nodes,
        "rails": {
            "epistemic": sorted(name for name, node in nodes.items() if node["rail"] == "epistemic"),
            "authority": sorted(name for name, node in nodes.items() if node["rail"] == "authority"),
            "reality": sorted(name for name, node in nodes.items() if node["rail"] == "reality"),
        },
        "edges": [
            ["governance_snapshot", "policy_decision"],
            ["policy_decision", "approval_route_closure"],
            ["approval_route_closure", "authorization_lease"],
            ["authorization_lease", "consequence_ownership"],
            ["consequence_ownership", "connector_attempt"],
            ["connector_attempt", "source_observation"],
            ["source_observation", "closure_dimensions"],
        ],
        "plain_reason": (
            "Only canonical VERIFIED with trusted source observation is successful."
        ),
    }
    graph["proof_graph_hash"] = sha256_payload(graph)
    return graph


__all__ = ["build_action_operator_proof_graph"]
