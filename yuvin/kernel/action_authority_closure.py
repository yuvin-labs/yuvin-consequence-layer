"""Deterministic approval quorum closure and authorization leases."""
from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from yuvin.kernel.action_authority_contracts import (
    ApprovalAttestationV2,
    ApprovalRouteClosureReceiptV2,
    AuthorizationLeaseV2,
    parse_authority_time,
)
from yuvin.kernel.action_authority_store import SQLiteActionAuthorityStore
from yuvin.kernel.action_read_models import canonical_payload_hash


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


@dataclass(frozen=True)
class ApprovalRouteStepV2:
    step_id: str
    required_roles: tuple[str, ...]
    quorum: int
    self_approval_allowed: bool
    expires_in_seconds: int

    def __post_init__(self) -> None:
        step_id = str(self.step_id or "").strip()
        roles = tuple(sorted(set(str(value or "").strip() for value in self.required_roles or () if str(value or "").strip())))
        if not step_id:
            raise ValueError("step_id is required")
        if not roles:
            raise ValueError("required_roles is required")
        if int(self.quorum) <= 0:
            raise ValueError("quorum must be positive")
        if int(self.expires_in_seconds) <= 0:
            raise ValueError("expires_in_seconds must be positive")
        object.__setattr__(self, "step_id", step_id)
        object.__setattr__(self, "required_roles", roles)
        object.__setattr__(self, "quorum", int(self.quorum))
        object.__setattr__(self, "expires_in_seconds", int(self.expires_in_seconds))

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class AuthorityClosureResult:
    status: str
    counted_principal_ids: tuple[str, ...] = ()
    missing_step_ids: tuple[str, ...] = ()
    route_closure: ApprovalRouteClosureReceiptV2 | None = None
    authorization_lease: AuthorizationLeaseV2 | None = None


@dataclass(frozen=True)
class StagedAuthorizationBundleV2:
    attestation: ApprovalAttestationV2
    route_closure: ApprovalRouteClosureReceiptV2
    authorization_lease: AuthorizationLeaseV2


class CanonicalAuthorityClosureService:
    """Closes only durable, exact, independently issued approval evidence."""

    def __init__(
        self,
        *,
        store: SQLiteActionAuthorityStore,
        clock: Callable[[], datetime] = _now,
        issuer_key_id: str = "yuvin-local-authority-key",
    ) -> None:
        self.store = store
        self._clock = clock
        self._issuer_key_id = str(issuer_key_id or "").strip()
        if not self._issuer_key_id:
            raise ValueError("issuer_key_id is required")

    def configure_route(
        self,
        *,
        tenant_id: str,
        action_id: str,
        route_id: str,
        route_revision_id: str,
        route_hash: str,
        steps: tuple[ApprovalRouteStepV2, ...],
    ) -> dict[str, Any]:
        normalized_steps = tuple(steps or ())
        if not normalized_steps:
            raise ValueError("approval route steps are required")
        if len({step.step_id for step in normalized_steps}) != len(normalized_steps):
            raise ValueError("duplicate approval route step")
        payload = {
            "schema_version": "yuvin.approval_route_binding.v2",
            "tenant_id": str(tenant_id or "").strip(),
            "action_id": str(action_id or "").strip(),
            "route_id": str(route_id or "").strip(),
            "route_revision_id": str(route_revision_id or "").strip(),
            "route_hash": str(route_hash or "").strip(),
            "steps": [step.to_dict() for step in normalized_steps],
        }
        for field in ("tenant_id", "action_id", "route_id", "route_revision_id", "route_hash"):
            if not payload[field]:
                raise ValueError(f"{field} is required")
        self.store.put_route(
            tenant_id=payload["tenant_id"],
            action_id=payload["action_id"],
            route_hash=payload["route_hash"],
            payload=payload,
        )
        return payload

    def record_attestation(self, attestation: ApprovalAttestationV2) -> AuthorityClosureResult:
        self._validate_attestation(attestation)
        self.store.put_attestation(attestation)
        return self.close_if_satisfied(tenant_id=attestation.tenant_id, action_id=attestation.action_id)

    def prepare_attestation(
        self,
        attestation: ApprovalAttestationV2,
    ) -> tuple[AuthorityClosureResult, StagedAuthorizationBundleV2 | None]:
        """Evaluate a vote without persisting a final authority bundle.

        Pending votes may be written independently.  A vote that closes quorum
        is returned as a staged bundle so the canonical action store can commit
        it with the authorization transition, receipt, and outbox.
        """
        self._validate_attestation(attestation)
        result = self._close_if_satisfied(
            tenant_id=attestation.tenant_id,
            action_id=attestation.action_id,
            extra_attestations=(attestation,),
            persist=False,
        )
        if result.authorization_lease is None or result.route_closure is None:
            self.store.put_attestation(attestation)
            return result, None
        return (
            result,
            StagedAuthorizationBundleV2(
                attestation=attestation,
                route_closure=result.route_closure,
                authorization_lease=result.authorization_lease,
            ),
        )

    def commit_staged_authorization(
        self,
        bundle: StagedAuthorizationBundleV2,
    ) -> AuthorityClosureResult:
        """Explicit non-atomic fallback for in-memory/local test stores only."""
        self.store.put_attestation(bundle.attestation)
        self.store.put_route_closure(bundle.route_closure)
        lease = self.store.put_authorization_lease(bundle.authorization_lease)
        return AuthorityClosureResult(
            status="authorized",
            counted_principal_ids=(),
            route_closure=bundle.route_closure,
            authorization_lease=lease,
        )

    def _validate_attestation(self, attestation: ApprovalAttestationV2) -> None:
        now = self._clock().astimezone(timezone.utc)
        issued_at = parse_authority_time(attestation.issued_at)
        if issued_at > now:
            raise ValueError("future approval attestation is not valid")
        if parse_authority_time(attestation.expires_at) <= now:
            raise ValueError("approval attestation expired")
        if attestation.revoked_at:
            raise ValueError("approval attestation revoked")
        context = self.store.governance_snapshot(attestation.tenant_id, attestation.action_id)
        policy = self.store.policy_decision(attestation.tenant_id, attestation.action_id)
        route = self.store.route(attestation.tenant_id, attestation.action_id)
        if context is None or policy is None or route is None:
            raise ValueError("authority chain is incomplete")
        if attestation.governance_snapshot_hash != context.snapshot_hash:
            raise ValueError("approval attestation action context mismatch")
        if attestation.policy_decision_hash != policy.decision_hash:
            raise ValueError("approval attestation policy mismatch")
        if (
            attestation.route_id != route["route_id"]
            or attestation.route_revision_id != route["route_revision_id"]
            or attestation.route_hash != route["route_hash"]
        ):
            raise ValueError("approval attestation route mismatch")
        step = self._step(route, attestation.step_id)
        if not step.self_approval_allowed and attestation.principal_id == context.requester_principal_id:
            raise ValueError("self_approval_blocked")
        if set(step.required_roles).isdisjoint(set(attestation.eligible_roles)):
            raise ValueError("approval principal is not eligible for route step")

    def close_if_satisfied(self, *, tenant_id: str, action_id: str) -> AuthorityClosureResult:
        return self._close_if_satisfied(
            tenant_id=tenant_id,
            action_id=action_id,
            extra_attestations=(),
            persist=True,
        )

    def _close_if_satisfied(
        self,
        *,
        tenant_id: str,
        action_id: str,
        extra_attestations: tuple[ApprovalAttestationV2, ...],
        persist: bool,
    ) -> AuthorityClosureResult:
        context = self.store.governance_snapshot(tenant_id, action_id)
        policy = self.store.policy_decision(tenant_id, action_id)
        route = self.store.route(tenant_id, action_id)
        if context is None or policy is None or route is None:
            raise ValueError("authority chain is incomplete")
        if policy.decision == "deny":
            raise ValueError("policy denied authorization")
        if policy.decision != "require_approval":
            raise ValueError("policy does not require this approval route")
        watermark = self.store.revocation_watermark(tenant_id, action_id)
        if watermark:
            raise ValueError("authority revoked")
        now = self._clock().astimezone(timezone.utc)
        attestations_by_id = {
            item.attestation_id: item
            for item in self.store.list_attestations(tenant_id, action_id)
        }
        for item in extra_attestations:
            existing = attestations_by_id.get(item.attestation_id)
            if existing is not None and existing.attestation_hash != item.attestation_hash:
                raise ValueError("attestation identity drift")
            attestations_by_id[item.attestation_id] = item
        attestations = tuple(
            attestations_by_id[key] for key in sorted(attestations_by_id)
        )
        if any(record.decision == "deny" for record in attestations):
            raise ValueError("authority denied")
        if any(record.decision == "revoke" or record.revoked_at for record in attestations):
            raise ValueError("authority revoked")
        accepted_ids: list[str] = []
        counted_principals: set[str] = set()
        missing: list[str] = []
        step_quorum: dict[str, int] = {}
        expiries: list[datetime] = []
        for step_payload in route["steps"]:
            step = ApprovalRouteStepV2(**step_payload)
            by_principal: dict[str, ApprovalAttestationV2] = {}
            for record in attestations:
                if record.step_id != step.step_id or record.decision != "approve":
                    continue
                if record.governance_snapshot_hash != context.snapshot_hash:
                    continue
                if record.policy_decision_hash != policy.decision_hash:
                    continue
                if record.route_hash != route["route_hash"]:
                    continue
                if parse_authority_time(record.issued_at) > now:
                    continue
                if parse_authority_time(record.expires_at) <= now:
                    continue
                if not step.self_approval_allowed and record.principal_id == context.requester_principal_id:
                    continue
                if set(step.required_roles).isdisjoint(set(record.eligible_roles)):
                    continue
                previous = by_principal.get(record.principal_id)
                if previous is None or parse_authority_time(record.issued_at) > parse_authority_time(previous.issued_at):
                    by_principal[record.principal_id] = record
            step_quorum[step.step_id] = step.quorum
            if len(by_principal) < step.quorum:
                missing.append(step.step_id)
                continue
            selected = sorted(by_principal.values(), key=lambda item: (item.issued_at, item.attestation_id))[: step.quorum]
            accepted_ids.extend(item.attestation_id for item in selected)
            counted_principals.update(item.principal_id for item in selected)
            expiries.extend(parse_authority_time(item.expires_at) for item in selected)
        if missing:
            return AuthorityClosureResult(
                status="pending_quorum",
                counted_principal_ids=tuple(sorted(counted_principals)),
                missing_step_ids=tuple(missing),
            )
        existing_closure = self.store.route_closure(tenant_id, action_id)
        existing_lease = self.store.current_authorization_lease(tenant_id, action_id)
        if existing_closure is not None and existing_lease is not None:
            return AuthorityClosureResult(
                status="authorized",
                counted_principal_ids=tuple(sorted(counted_principals)),
                route_closure=existing_closure,
                authorization_lease=existing_lease,
            )
        policy_expiry = parse_authority_time(policy.evaluated_at) + timedelta(
            seconds=policy.max_authorization_lifetime_seconds
        )
        earliest_expiry = min(expiries + [policy_expiry])
        if earliest_expiry <= now:
            raise ValueError("authority inputs expired")
        closure = ApprovalRouteClosureReceiptV2.issue(
            tenant_id=tenant_id,
            action_id=action_id,
            governance_snapshot_hash=context.snapshot_hash,
            policy_decision_hash=policy.decision_hash,
            route_id=route["route_id"],
            route_revision_id=route["route_revision_id"],
            route_hash=route["route_hash"],
            accepted_attestation_ids=tuple(accepted_ids),
            rejected_attestation_ids=tuple(
                item.attestation_id for item in attestations if item.attestation_id not in set(accepted_ids)
            ),
            step_quorum=step_quorum,
            requester_approver_separation_satisfied=context.requester_principal_id not in counted_principals,
            closed_at=_iso(now),
            earliest_expiry=_iso(earliest_expiry),
            revocation_watermark=watermark,
        )
        if persist:
            closure = self.store.put_route_closure(closure)
        lease = AuthorizationLeaseV2.issue(
            context=context,
            policy_decision=policy,
            route_closure=closure,
            authorization_generation=self.store.next_authorization_generation(tenant_id, action_id),
            valid_from=_iso(now),
            expires_at=_iso(earliest_expiry),
            revocation_watermark=watermark,
            issuer_key_id=self._issuer_key_id,
        )
        if persist:
            lease = self.store.put_authorization_lease(lease)
        return AuthorityClosureResult(
            status="authorized",
            counted_principal_ids=tuple(sorted(counted_principals)),
            route_closure=closure,
            authorization_lease=lease,
        )

    def require_live_lease(
        self,
        *,
        tenant_id: str,
        action_id: str,
        state_version: int,
    ) -> AuthorizationLeaseV2:
        lease = self.store.current_authorization_lease(tenant_id, action_id)
        if lease is None:
            raise ValueError("authorization lease is missing")
        now = self._clock().astimezone(timezone.utc)
        if parse_authority_time(lease.valid_from) > now or parse_authority_time(lease.expires_at) <= now:
            raise ValueError("authorization lease expired")
        watermark = self.store.revocation_watermark(tenant_id, action_id)
        if watermark != lease.revocation_watermark:
            raise ValueError("authorization lease revoked")
        if int(state_version) != lease.expected_state_version:
            raise ValueError("authorization lease state version mismatch")
        context = self.store.governance_snapshot(tenant_id, action_id)
        if context is None or context.snapshot_hash != lease.governance_snapshot_hash:
            raise ValueError("authorization lease context drift")
        return lease

    def revoke_authority(
        self,
        *,
        tenant_id: str,
        action_id: str,
        principal_id: str,
        reason_code: str,
    ) -> int:
        return self.store.append_revocation(
            tenant_id=str(tenant_id or "").strip(),
            action_id=str(action_id or "").strip(),
            principal_id=str(principal_id or "").strip(),
            reason_code=str(reason_code or "").strip(),
            revoked_at=_iso(self._clock()),
        )

    @staticmethod
    def _step(route: dict[str, Any], step_id: str) -> ApprovalRouteStepV2:
        for row in route.get("steps") or ():
            if str(row.get("step_id") or "") == str(step_id or ""):
                return ApprovalRouteStepV2(**row)
        raise ValueError("approval route step is unknown")


__all__ = [
    "ApprovalRouteStepV2",
    "AuthorityClosureResult",
    "CanonicalAuthorityClosureService",
    "StagedAuthorizationBundleV2",
]
