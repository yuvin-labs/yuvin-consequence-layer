"""Fail-closed Passport v2 reconciliation gate for canonical readback.

The gate does not write action state, fabricate source observations, or invoke
connectors.  It is an optional boundary in front of the existing canonical
``READBACK_PENDING -> VERIFIED`` transition: when an action has an immutable
assurance-profile binding, the gate requires a separately persisted,
conjunctive reconciliation claim with the exact profile, action, attempt,
reservation, operation, commit-token, and readback-plan bindings.

The existing action lifecycle has no distinct reconciliation artifact kind.
This module therefore intentionally does not overload ``READBACK_DECISION``
with a second semantic type.  The immutable typed claim remains durable in the
same canonical SQLite persistence domain and later snapshot work can include
it explicitly.
"""
from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

from yuvin.kernel.action_lifecycle import ActionState
from yuvin.kernel.consequence_assurance_profiles import (
    SQLiteConsequenceAssuranceProfileStore,
)
from yuvin.kernel.consequence_passport_claim_records import (
    ConsequenceReconciliationDecisionV2,
    SQLiteConsequencePassportClaimStore,
)
from yuvin.kernel.consequence_passport_contracts_v2 import (
    sha256_consequence_passport_value_v2,
)


PASSPORT_RECONCILIATION_READBACK_GATE_V2_SCHEMA_VERSION = (
    "yuvin.passport_reconciliation_readback_gate.v2"
)


def _text(value: Any, name: str) -> str:
    text = str(value or "").strip()
    if not text:
        raise ValueError(f"passport_reconciliation.{name}_required")
    return text


def _positive_integer(value: Any, name: str) -> int:
    if isinstance(value, bool):
        raise ValueError(f"passport_reconciliation.{name}_invalid")
    try:
        result = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"passport_reconciliation.{name}_invalid") from exc
    if result < 1:
        raise ValueError(f"passport_reconciliation.{name}_invalid")
    return result


def _mapping(value: Any, name: str) -> Mapping[str, Any]:
    if isinstance(value, Mapping):
        return value
    to_dict = getattr(value, "to_dict", None)
    if callable(to_dict):
        candidate = to_dict()
        if isinstance(candidate, Mapping):
            return candidate
    raise ValueError(f"passport_reconciliation.{name}_mapping_required")


def _field(value: Mapping[str, Any], name: str) -> Any:
    if name in value:
        return value[name]
    identity = value.get("identity")
    if isinstance(identity, Mapping) and name in identity:
        return identity[name]
    return None


def consequence_passport_identifier_hash_v2(value: Any) -> str:
    """Hash one canonical identifier without returning its plaintext."""

    return sha256_consequence_passport_value_v2(
        {"identifier": _text(value, "identifier")}
    )


def consequence_passport_effect_reservation_hash_v2(
    ownership: Mapping[str, Any],
) -> str:
    """Hash the current durable effect-reservation tuple exactly once.

    The tuple is read from the canonical action store's fenced dispatch
    snapshot; it is not supplied by the agent, reader, or claim writer.
    """

    fields = {
        "tenant_id": _text(ownership.get("tenant_id"), "ownership.tenant_id"),
        "action_id": _text(ownership.get("action_id"), "ownership.action_id"),
        "effect_id": _text(ownership.get("effect_id"), "ownership.effect_id"),
        "external_authority_domain_id": _text(
            ownership.get("external_authority_domain_id"),
            "ownership.external_authority_domain_id",
        ),
        "command_id": _text(ownership.get("command_id"), "ownership.command_id"),
        "consequence_ownership_epoch": _positive_integer(
            ownership.get("consequence_ownership_epoch"),
            "ownership.consequence_ownership_epoch",
        ),
    }
    return sha256_consequence_passport_value_v2(fields)


class PassportReconciliationReadbackGateV2:
    """Require an exact, persisted reconciliation decision for bound actions."""

    def __init__(
        self,
        *,
        action_store: Any,
        assurance_profile_store: SQLiteConsequenceAssuranceProfileStore,
        claim_store: SQLiteConsequencePassportClaimStore,
    ) -> None:
        current_snapshot = getattr(action_store, "current_dispatch_snapshot_v2", None)
        if not callable(current_snapshot):
            raise ValueError(
                "passport_reconciliation.action_store_dispatch_snapshot_required"
            )
        if not isinstance(
            assurance_profile_store, SQLiteConsequenceAssuranceProfileStore
        ):
            raise TypeError("passport_reconciliation.assurance_profile_store_required")
        if not isinstance(claim_store, SQLiteConsequencePassportClaimStore):
            raise TypeError("passport_reconciliation.claim_store_required")
        if Path(assurance_profile_store.path).resolve() != Path(claim_store.path).resolve():
            raise ValueError("passport_reconciliation.store_transaction_domain_mismatch")
        self._action_store = action_store
        self._assurance_profile_store = assurance_profile_store
        self._claim_store = claim_store

    def assert_settlement_verified_transition(
        self,
        *,
        tenant_id: str,
        action_id: str,
        state_version: int,
        attempt: Mapping[str, Any],
    ) -> ConsequenceReconciliationDecisionV2 | None:
        """Require the same exact reconciled conjunction for settlement success.

        Settlement runs from ``SETTLEMENT_PENDING`` rather than
        ``READBACK_PENDING``, so the immediate-readback gate cannot be reused
        verbatim. The claim must still be bound to the current settlement version,
        attempt, ownership, profile, and source identities.
        """

        tenant = _text(tenant_id, "tenant_id")
        action = _text(action_id, "action_id")
        version = _positive_integer(state_version, "state_version")
        supplied_attempt = _mapping(attempt, "attempt")
        try:
            binding = self._assurance_profile_store.binding_for_action(
                tenant_id=tenant,
                action_id=action,
            )
        except ValueError as exc:
            if str(exc) == "action_assurance_profile_binding.action_binding_missing":
                return None
            raise
        profile = self._assurance_profile_store.profile_for_action(
            tenant_id=tenant,
            action_id=action,
        )

        snapshot = _mapping(
            self._action_store.current_dispatch_snapshot_v2(
                tenant_id=tenant,
                action_id=action,
                attempt_id=_text(supplied_attempt.get("attempt_id"), "attempt_id"),
                effect_id=_text(supplied_attempt.get("effect_id"), "effect_id"),
            ),
            "dispatch_snapshot",
        )
        record = _mapping(snapshot.get("record"), "dispatch_snapshot.record")
        if (
            str(_field(record, "state") or "") != ActionState.SETTLEMENT_PENDING.value
            or _positive_integer(_field(record, "state_version"), "record.state_version")
            != version
        ):
            raise ValueError("passport_reconciliation.state_version_mismatch")
        stored_attempt = _mapping(snapshot.get("attempt"), "dispatch_snapshot.attempt")
        if (
            _text(stored_attempt.get("tenant_id"), "stored_attempt.tenant_id")
            != tenant
            or _text(stored_attempt.get("action_id"), "stored_attempt.action_id")
            != action
        ):
            raise ValueError("passport_reconciliation.attempt_identity_mismatch")
        for field_name in (
            "tenant_id",
            "action_id",
            "attempt_id",
            "operation_id",
            "effect_id",
            "idempotency_key",
            "readback_plan_id",
            "source_system",
        ):
            if _text(stored_attempt.get(field_name), f"stored_attempt.{field_name}") != _text(
                supplied_attempt.get(field_name), f"attempt.{field_name}"
            ):
                raise ValueError("passport_reconciliation.attempt_binding_mismatch")
        if str(stored_attempt.get("dispatch_status") or "") not in {
            "READBACK_REQUIRED",
            "READBACK_RESOLVED",
        }:
            raise ValueError("passport_reconciliation.attempt_not_readback_pending")
        ownership = _mapping(snapshot.get("ownership"), "dispatch_snapshot.ownership")
        if (
            _text(ownership.get("tenant_id"), "ownership.tenant_id") != tenant
            or _text(ownership.get("action_id"), "ownership.action_id") != action
            or _text(ownership.get("effect_id"), "ownership.effect_id")
            != _text(stored_attempt.get("effect_id"), "stored_attempt.effect_id")
        ):
            raise ValueError("passport_reconciliation.ownership_binding_mismatch")

        decision = self._claim_store.reconciliation_decision(
            tenant_id=tenant,
            action_id=action,
            state_version=version,
            attempt_id=_text(stored_attempt.get("attempt_id"), "stored_attempt.attempt_id"),
        )
        expected_sources = tuple(sorted(profile.required_reconciliation_sources))
        if (
            binding.profile_hash != profile.profile_hash
            or decision.assurance_profile_hash != binding.profile_hash
            or decision.required_source_ids != expected_sources
            or not decision.verified
        ):
            raise ValueError("passport_reconciliation.profile_or_conjunction_mismatch")
        expected = {
            "tenant_id": tenant,
            "action_id": action,
            "state_version": version,
            "attempt_id": _text(stored_attempt.get("attempt_id"), "stored_attempt.attempt_id"),
            "effect_reservation_hash": consequence_passport_effect_reservation_hash_v2(
                ownership
            ),
            "operation_token_hash": consequence_passport_identifier_hash_v2(
                stored_attempt.get("operation_id")
            ),
            "commit_token_hash": consequence_passport_identifier_hash_v2(
                stored_attempt.get("idempotency_key")
            ),
            "readback_plan_id": _text(
                stored_attempt.get("readback_plan_id"),
                "stored_attempt.readback_plan_id",
            ),
        }
        if any(getattr(decision, name) != value for name, value in expected.items()):
            raise ValueError("passport_reconciliation.decision_binding_mismatch")
        return decision

    def assert_verified_transition(
        self,
        *,
        tenant_id: str,
        action_id: str,
        state_version: int,
        attempt: Mapping[str, Any],
    ) -> ConsequenceReconciliationDecisionV2 | None:
        """Return the exact claim or fail closed before canonical verification.

        ``None`` is returned only for a legacy action with no Passport v2
        assurance binding. A profile-bound action can never fall back to the
        single-source readback path.
        """

        tenant = _text(tenant_id, "tenant_id")
        action = _text(action_id, "action_id")
        version = _positive_integer(state_version, "state_version")
        supplied_attempt = _mapping(attempt, "attempt")
        try:
            binding = self._assurance_profile_store.binding_for_action(
                tenant_id=tenant,
                action_id=action,
            )
        except ValueError as exc:
            if str(exc) == "action_assurance_profile_binding.action_binding_missing":
                return None
            raise
        profile = self._assurance_profile_store.profile_for_action(
            tenant_id=tenant,
            action_id=action,
        )

        snapshot = _mapping(
            self._action_store.current_dispatch_snapshot_v2(
                tenant_id=tenant,
                action_id=action,
                attempt_id=_text(supplied_attempt.get("attempt_id"), "attempt_id"),
                effect_id=_text(supplied_attempt.get("effect_id"), "effect_id"),
            ),
            "dispatch_snapshot",
        )
        record = _mapping(snapshot.get("record"), "dispatch_snapshot.record")
        if (
            str(_field(record, "state") or "") != ActionState.READBACK_PENDING.value
            or _positive_integer(_field(record, "state_version"), "record.state_version")
            != version
        ):
            raise ValueError("passport_reconciliation.state_version_mismatch")
        stored_attempt = _mapping(snapshot.get("attempt"), "dispatch_snapshot.attempt")
        if (
            _text(stored_attempt.get("tenant_id"), "stored_attempt.tenant_id")
            != tenant
            or _text(stored_attempt.get("action_id"), "stored_attempt.action_id")
            != action
        ):
            raise ValueError("passport_reconciliation.attempt_identity_mismatch")
        for field_name in (
            "tenant_id",
            "action_id",
            "attempt_id",
            "operation_id",
            "effect_id",
            "idempotency_key",
            "readback_plan_id",
            "source_system",
        ):
            if _text(stored_attempt.get(field_name), f"stored_attempt.{field_name}") != _text(
                supplied_attempt.get(field_name), f"attempt.{field_name}"
            ):
                raise ValueError("passport_reconciliation.attempt_binding_mismatch")
        if str(stored_attempt.get("dispatch_status") or "") != "READBACK_REQUIRED":
            raise ValueError("passport_reconciliation.attempt_not_readback_pending")
        ownership = _mapping(snapshot.get("ownership"), "dispatch_snapshot.ownership")
        if (
            _text(ownership.get("tenant_id"), "ownership.tenant_id") != tenant
            or _text(ownership.get("action_id"), "ownership.action_id") != action
            or _text(ownership.get("effect_id"), "ownership.effect_id")
            != _text(stored_attempt.get("effect_id"), "stored_attempt.effect_id")
        ):
            raise ValueError("passport_reconciliation.ownership_binding_mismatch")

        decision = self._claim_store.reconciliation_decision(
            tenant_id=tenant,
            action_id=action,
            state_version=version,
            attempt_id=_text(stored_attempt.get("attempt_id"), "stored_attempt.attempt_id"),
        )
        expected_sources = tuple(sorted(profile.required_reconciliation_sources))
        if (
            binding.profile_hash != profile.profile_hash
            or decision.assurance_profile_hash != binding.profile_hash
            or decision.required_source_ids != expected_sources
            or not decision.verified
        ):
            raise ValueError("passport_reconciliation.profile_or_conjunction_mismatch")
        expected = {
            "tenant_id": tenant,
            "action_id": action,
            "state_version": version,
            "attempt_id": _text(stored_attempt.get("attempt_id"), "stored_attempt.attempt_id"),
            "effect_reservation_hash": consequence_passport_effect_reservation_hash_v2(
                ownership
            ),
            "operation_token_hash": consequence_passport_identifier_hash_v2(
                stored_attempt.get("operation_id")
            ),
            "commit_token_hash": consequence_passport_identifier_hash_v2(
                stored_attempt.get("idempotency_key")
            ),
            "readback_plan_id": _text(
                stored_attempt.get("readback_plan_id"),
                "stored_attempt.readback_plan_id",
            ),
        }
        if any(getattr(decision, name) != value for name, value in expected.items()):
            raise ValueError("passport_reconciliation.decision_binding_mismatch")
        return decision


__all__ = [
    "PASSPORT_RECONCILIATION_READBACK_GATE_V2_SCHEMA_VERSION",
    "PassportReconciliationReadbackGateV2",
    "consequence_passport_effect_reservation_hash_v2",
    "consequence_passport_identifier_hash_v2",
]
