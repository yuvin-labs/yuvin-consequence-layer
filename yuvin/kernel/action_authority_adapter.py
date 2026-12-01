"""Runtime adapter from trusted action commands to authority closure."""
from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from yuvin.kernel.action_authority_closure import (
    AuthorityClosureResult,
    CanonicalAuthorityClosureService,
    StagedAuthorizationBundleV2,
)
from yuvin.kernel.action_authority_contracts import (
    ApprovalAttestationV2,
    AuthorizationLeaseV2,
    authority_artifact_hash_preimage_v2,
)
from yuvin.kernel.action_command_contracts import (
    ActionCommandKind,
    ActionCommandRequest,
    TrustedActionPrincipal,
)
from yuvin.kernel.action_read_models import ActionDescriptor, canonical_payload_hash
from yuvin.kernel.action_transition_service import StoredActionRecord, TransitionActionCommand
from yuvin.kernel.action_lifecycle import ArtifactKind, TransitionEvidence


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


@dataclass(frozen=True)
class ClosedApprovalDecision:
    status: str
    closure_result: AuthorityClosureResult
    authority_bundle: StagedAuthorizationBundleV2 | None = None

    @property
    def authorization_lease(self):
        return self.closure_result.authorization_lease


class ProofCarryingActionAuthorityService:
    """Issues one server-trusted vote and closes only durable quorum evidence."""

    def __init__(
        self,
        *,
        closure_service: CanonicalAuthorityClosureService,
        attestation_signing_key: bytes,
        issuer_key_id: str,
        require_identity_assurance: bool = True,
        context_compiler: Any | None = None,
        clock: Callable[[], datetime] = _now,
    ) -> None:
        if not isinstance(attestation_signing_key, bytes) or len(attestation_signing_key) < 32:
            raise ValueError("attestation signing key must contain at least 32 bytes")
        self.closure_service = closure_service
        self._signing_key = attestation_signing_key
        self._issuer_key_id = str(issuer_key_id or "").strip()
        self._require_identity_assurance = bool(require_identity_assurance)
        self._context_compiler = context_compiler
        self._clock = clock
        if not self._issuer_key_id:
            raise ValueError("issuer_key_id is required")

    def authorize(self, *, actor: TrustedActionPrincipal, command: ActionCommandRequest) -> None:
        if not actor.has_role("authority", "operator_command"):
            raise ValueError("command requires trusted operator context")
        if command.command == ActionCommandKind.APPROVE and not actor.has_role("authority"):
            raise ValueError("approval requires trusted authority role")

    def submit_approval(
        self,
        *,
        action: StoredActionRecord,
        descriptor: ActionDescriptor,
        command: ActionCommandRequest,
    ) -> ClosedApprovalDecision:
        self.authorize(actor=command.actor, command=command)
        if self._context_compiler is not None:
            self._context_compiler.ensure_for_action(
                action=action,
                descriptor=descriptor,
            )
        context = self.closure_service.store.governance_snapshot(command.tenant_id, command.action_id)
        policy = self.closure_service.store.policy_decision(command.tenant_id, command.action_id)
        route = self.closure_service.store.route(command.tenant_id, command.action_id)
        if context is None or policy is None or route is None:
            raise ValueError("closed authority records are missing")
        if action.identity.target_hash != descriptor.target_hash or action.identity.parameters_hash != descriptor.parameters_hash:
            raise ValueError("canonical descriptor identity drift")
        if context.target_hash != descriptor.target_hash or context.parameters_hash != descriptor.parameters_hash:
            raise ValueError("governance snapshot descriptor drift")
        if context.state_version != command.expected_state_version:
            raise ValueError("governance snapshot state version is stale")
        actor = command.actor
        if self._require_identity_assurance:
            missing = [
                name
                for name in ("identity_provider_id", "identity_session_hash", "identity_jti_hash", "acr", "auth_time")
                if not str(getattr(actor, name) or "").strip()
            ]
            if not actor.amr:
                missing.append("amr")
            if missing:
                raise ValueError("trusted identity assurance is incomplete: " + ",".join(missing))
        selected_step: dict[str, Any] | None = None
        for step in route.get("steps") or ():
            required_roles = {str(value) for value in step.get("required_roles") or ()}
            if not required_roles.isdisjoint(set(actor.roles)):
                selected_step = dict(step)
                break
        if selected_step is None:
            raise ValueError("principal is not eligible for any approval route step")
        now = self._clock().astimezone(timezone.utc)
        expires_at = now + timedelta(seconds=int(selected_step.get("expires_in_seconds") or 0))
        identity_session_hash = actor.identity_session_hash or canonical_payload_hash(
            {
                "tenant_id": actor.tenant_id,
                "principal_id": actor.principal_id,
                "command_id": command.command_id,
                "local_test_only": True,
            }
        )
        identity_jti_hash = actor.identity_jti_hash or canonical_payload_hash(
            {"principal_id": actor.principal_id, "command_id": command.command_id}
        )
        auth_time = actor.auth_time or _iso(now)
        signature_payload = {
            "tenant_id": command.tenant_id,
            "action_id": command.action_id,
            "snapshot_hash": context.snapshot_hash,
            "policy_decision_hash": policy.decision_hash,
            "route_hash": route["route_hash"],
            "step_id": selected_step["step_id"],
            "principal_id": actor.principal_id,
            "command_id": command.command_id,
            "issued_at": _iso(now),
        }
        signature = "sha256:" + hmac.new(
            self._signing_key,
            canonical_payload_hash(signature_payload).encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        attestation = ApprovalAttestationV2.issue_trusted(
            context=context,
            policy_decision=policy,
            route_id=route["route_id"],
            route_revision_id=route["route_revision_id"],
            route_hash=route["route_hash"],
            step_id=selected_step["step_id"],
            principal_id=actor.principal_id,
            eligible_roles=actor.roles,
            decision="approve",
            identity_session_hash=identity_session_hash,
            identity_jti_hash=identity_jti_hash,
            acr=actor.acr or "explicit_local_test",
            amr=actor.amr or ("explicit_local_test",),
            auth_time=auth_time,
            issued_at=_iso(now),
            expires_at=_iso(expires_at),
            issuer_key_id=self._issuer_key_id,
            signature=signature,
        )
        result, bundle = self.closure_service.prepare_attestation(attestation)
        return ClosedApprovalDecision(
            status=result.status,
            closure_result=result,
            authority_bundle=bundle,
        )

    def commit_staged_authorization(
        self,
        bundle: StagedAuthorizationBundleV2,
    ) -> AuthorityClosureResult:
        return self.closure_service.commit_staged_authorization(bundle)

    def authorization_artifact_materializations(
        self,
        *,
        authorization_lease: AuthorizationLeaseV2,
    ) -> tuple[tuple[Any, dict[str, Any]], ...]:
        """Return the exact preimage payloads for a staged authority lease.

        These are intentionally derived from the trusted authority store and
        lease, never from an action-command body.  The caller must put them in
        the same SQLite transaction as the corresponding ``AUTHORIZED``
        transition; a full ``to_dict()`` would include self-hashes and alter
        the authoritative content hash.
        """

        if not isinstance(authorization_lease, AuthorizationLeaseV2):
            raise TypeError("authorization lease is required")
        policy = self.closure_service.store.policy_decision(
            authorization_lease.tenant_id,
            authorization_lease.action_id,
        )
        if (
            policy is None
            or policy.tenant_id != authorization_lease.tenant_id
            or policy.action_id != authorization_lease.action_id
            or policy.decision_hash != authorization_lease.policy_decision_hash
        ):
            raise ValueError("authority policy artifact source is unavailable")
        authority_ref, policy_ref = authorization_lease.artifact_refs()
        authority_payload = authority_artifact_hash_preimage_v2(
            authorization_lease.to_dict(),
            hash_field="lease_hash",
        )
        policy_payload = authority_artifact_hash_preimage_v2(
            policy.to_dict(),
            hash_field="decision_hash",
        )
        if (
            canonical_payload_hash(authority_payload) != authority_ref.content_sha256
            or canonical_payload_hash(policy_payload) != policy_ref.content_sha256
        ):
            raise ValueError("authority artifact preimage mismatch")
        return (
            (authority_ref, authority_payload),
            (policy_ref, policy_payload),
        )

    def validate_authorization_transition(
        self,
        *,
        command: TransitionActionCommand,
        resolved_evidence: TransitionEvidence,
    ) -> None:
        lease = self.closure_service.require_live_lease(
            tenant_id=command.tenant_id,
            action_id=command.action_id,
            state_version=command.expected_state_version + 1,
        )
        expected = {(ref.kind, ref.artifact_id, ref.content_sha256) for ref in lease.artifact_refs()}
        supplied = {
            (ref.kind, ref.artifact_id, ref.content_sha256)
            for ref in resolved_evidence.refs
            if ref.kind in {ArtifactKind.AUTHORITY_DECISION, ArtifactKind.POLICY_SNAPSHOT}
        }
        if supplied != expected:
            raise ValueError("authorization transition does not carry the exact live authority lease")
        if any(ref.source_system != "canonical_authority_closure" for ref in resolved_evidence.refs):
            raise ValueError("authorization transition contains an untrusted authority source")

    def validate_staged_authorization_transition(
        self,
        *,
        command: TransitionActionCommand,
        resolved_evidence: TransitionEvidence,
        authority_bundle: StagedAuthorizationBundleV2,
    ) -> None:
        if not isinstance(authority_bundle, StagedAuthorizationBundleV2):
            raise ValueError("staged authorization bundle is invalid")
        lease = authority_bundle.authorization_lease
        closure = authority_bundle.route_closure
        attestation = authority_bundle.attestation
        if (
            lease.tenant_id != command.tenant_id
            or lease.action_id != command.action_id
            or lease.expected_state_version != command.expected_state_version + 1
            or closure.tenant_id != command.tenant_id
            or closure.action_id != command.action_id
            or attestation.tenant_id != command.tenant_id
            or attestation.action_id != command.action_id
            or lease.route_closure_hash != closure.closure_hash
            or attestation.attestation_id not in set(closure.accepted_attestation_ids)
        ):
            raise ValueError("staged authorization bundle does not bind the transition")
        expected = {
            (ref.kind, ref.artifact_id, ref.content_sha256)
            for ref in lease.artifact_refs()
        }
        supplied = {
            (ref.kind, ref.artifact_id, ref.content_sha256)
            for ref in resolved_evidence.refs
            if ref.kind in {ArtifactKind.AUTHORITY_DECISION, ArtifactKind.POLICY_SNAPSHOT}
        }
        if supplied != expected:
            raise ValueError("authorization transition does not carry the staged authority lease")
        if any(
            ref.source_system != "canonical_authority_closure"
            for ref in resolved_evidence.refs
        ):
            raise ValueError("authorization transition contains an untrusted authority source")

    def validate_reservation_authority(
        self,
        *,
        tenant_id: str,
        action_id: str,
        expected_state_version: int,
        effect_id: str,
        mandate_use_id: str = "",
        exposure_requirements: tuple[dict[str, Any], ...] = (),
    ):
        lease = self.closure_service.require_live_lease(
            tenant_id=tenant_id,
            action_id=action_id,
            state_version=expected_state_version,
        )
        if lease.effect_id != str(effect_id or "").strip():
            raise ValueError("reservation effect does not match authorization lease")
        supplied_mandate = str(mandate_use_id or "").strip()
        required_mandates = set(lease.mandate_requirements)
        if required_mandates and supplied_mandate not in required_mandates:
            raise ValueError("reservation mandate does not match authorization lease")
        if not required_mandates and supplied_mandate:
            raise ValueError("reservation adds an unauthorized mandate")
        supplied_exposures = tuple(
            sorted(
                (dict(value) for value in exposure_requirements or ()),
                key=canonical_payload_hash,
            )
        )
        expected_exposures = tuple(
            sorted(
                (dict(value) for value in lease.exposure_requirements or ()),
                key=canonical_payload_hash,
            )
        )
        if supplied_exposures != expected_exposures:
            raise ValueError("reservation exposure does not match authorization lease")
        return lease
        return lease


__all__ = ["ClosedApprovalDecision", "ProofCarryingActionAuthorityService"]
