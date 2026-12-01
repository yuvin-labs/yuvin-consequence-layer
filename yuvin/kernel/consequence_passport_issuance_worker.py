"""Durable SQLite worker for frozen Consequence Passport v2 issuance intents.

The worker is deliberately downstream of canonical action state and upstream of
no action transition.  It never accepts an action payload, evidence, key id,
or envelope from a caller.  It claims a *previously frozen* ledger intent,
reconstructs the already validated :class:`ConsequencePassportPayloadV2`, and
passes only that typed object to the trusted issuer supplied by the deployment.

An issuer is expected to hold the signing capability outside this module.  A
separate pinned verifier is required before an envelope is persisted.  The
ledger repeats its own configured verification callback inside the durable
write, so neither an issuer response nor a worker-local boolean becomes a
success condition on its own.

This is a focused SQLite worker, not an application lifecycle integration or a
public issuance API.  A process death after claim is safe: the frozen intent is
reclaimed after its lease expires and no caller can replace its payload bytes.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Protocol, runtime_checkable

from yuvin.kernel.consequence_passport_contracts_v2 import (
    ConsequencePassportEnvelopeV2,
    ConsequencePassportPayloadV2,
    canonical_consequence_passport_json_v2,
    decode_consequence_passport_json_v2,
)
from yuvin.kernel.consequence_passport_issuance_ledger import (
    ConsequencePassportIssuanceIntentV1,
    SQLiteConsequencePassportIssuanceLedger,
)


_WORKER_RESULT_STATUSES = {
    "IDLE",
    "ENVELOPE_RECORDED",
    "RETRY_SCHEDULED",
    "INTERVENTION_REQUIRED",
    "LEASE_LOST",
}


class RetryableConsequencePassportIssuanceError(RuntimeError):
    """An explicit transient condition from a trusted issuer adapter.

    The exception message is intentionally never persisted or returned from
    this worker.  Adapters use it only to select the stable retry reason below.
    """


@runtime_checkable
class ConsequencePassportFrozenPayloadIssuerV2(Protocol):
    """Narrow signing boundary: only a validated frozen payload can enter."""

    def issue_frozen_payload(
        self, payload: ConsequencePassportPayloadV2
    ) -> Mapping[str, Any]:
        """Return one signed envelope for ``payload`` or raise a safe error."""


@dataclass(frozen=True)
class ConsequencePassportIssuanceWorkerResultV1:
    """Secret-free outcome for one durable issuance work attempt."""

    status: str
    tenant_id: str
    intent_id: str = ""
    action_id: str = ""
    attempt_count: int = 0
    envelope_id: str = ""
    reason_code: str = ""

    def __post_init__(self) -> None:
        if self.status not in _WORKER_RESULT_STATUSES:
            raise ValueError("consequence_passport_issuance_worker.result_status_invalid")
        if not isinstance(self.tenant_id, str) or not self.tenant_id:
            raise ValueError("consequence_passport_issuance_worker.result_tenant_invalid")
        if not isinstance(self.intent_id, str) or not isinstance(self.action_id, str):
            raise ValueError("consequence_passport_issuance_worker.result_identity_invalid")
        if isinstance(self.attempt_count, bool) or not isinstance(self.attempt_count, int) or self.attempt_count < 0:
            raise ValueError("consequence_passport_issuance_worker.result_attempt_invalid")
        if not isinstance(self.envelope_id, str) or not isinstance(self.reason_code, str):
            raise ValueError("consequence_passport_issuance_worker.result_fields_invalid")


class SQLiteConsequencePassportIssuanceWorkerV2:
    """Claim, sign, pinned-verify, and durably record one frozen v2 intent.

    ``trusted_issuer`` is deliberately an object protocol rather than a generic
    ``Callable``.  Its sole method receives :class:`ConsequencePassportPayloadV2`
    rather than a JSON mapping or raw canonical string.  This makes accidental
    exposure as a "sign arbitrary payload" endpoint harder at the composition
    root and keeps the worker's call graph auditable.
    """

    def __init__(
        self,
        *,
        issuance_ledger: SQLiteConsequencePassportIssuanceLedger,
        worker_id: str,
        trusted_issuer: ConsequencePassportFrozenPayloadIssuerV2,
        pinned_trust_verifier: Callable[[Mapping[str, Any]], bool],
        lease_seconds: int = 60,
        retry_after_seconds: int = 30,
    ) -> None:
        if not isinstance(issuance_ledger, SQLiteConsequencePassportIssuanceLedger):
            raise TypeError("consequence_passport_issuance_worker.sqlite_ledger_required")
        if not isinstance(worker_id, str) or not worker_id:
            raise ValueError("consequence_passport_issuance_worker.worker_id_invalid")
        if not isinstance(trusted_issuer, ConsequencePassportFrozenPayloadIssuerV2):
            raise TypeError("consequence_passport_issuance_worker.trusted_issuer_required")
        if not callable(pinned_trust_verifier):
            raise TypeError("consequence_passport_issuance_worker.pinned_verifier_required")
        if isinstance(lease_seconds, bool) or not isinstance(lease_seconds, int) or lease_seconds < 1:
            raise ValueError("consequence_passport_issuance_worker.lease_seconds_invalid")
        if isinstance(retry_after_seconds, bool) or not isinstance(retry_after_seconds, int) or retry_after_seconds < 1:
            raise ValueError("consequence_passport_issuance_worker.retry_after_seconds_invalid")
        self._issuance_ledger = issuance_ledger
        self._worker_id = worker_id
        self._trusted_issuer = trusted_issuer
        self._pinned_trust_verifier = pinned_trust_verifier
        self._lease_seconds = lease_seconds
        self._retry_after_seconds = retry_after_seconds

    @property
    def database_path(self) -> Path:
        """Expose only the co-located durable database identity for diagnostics."""

        return Path(self._issuance_ledger.path)

    def run_once(
        self,
        *,
        tenant_id: str,
        now: str | None = None,
    ) -> ConsequencePassportIssuanceWorkerResultV1:
        """Process at most one currently claimable frozen intent for ``tenant_id``.

        A normal signing/database failure receives a stable safe reason and is
        durably retried or escalated.  ``BaseException`` deliberately escapes:
        a process kill must leave the claim leased for deterministic recovery,
        rather than pretending an interrupted signer invocation completed.
        """

        claimed = self._issuance_ledger.claim_next(
            tenant_id=tenant_id,
            worker_id=self._worker_id,
            lease_seconds=self._lease_seconds,
            now=now,
        )
        if claimed is None:
            return ConsequencePassportIssuanceWorkerResultV1(
                status="IDLE", tenant_id=tenant_id
            )

        try:
            payload = self._frozen_typed_payload(claimed)
        except (TypeError, ValueError):
            return self._intervention(
                claimed, reason_code="passport.frozen_payload_invalid", now=now
            )

        try:
            envelope = self._trusted_issuer.issue_frozen_payload(payload)
        except (RetryableConsequencePassportIssuanceError, TimeoutError, ConnectionError, OSError):
            return self._retry(
                claimed, reason_code="passport.signer.transient", now=now
            )
        except Exception:
            return self._intervention(
                claimed, reason_code="passport.signer.failed", now=now
            )

        try:
            typed_envelope = ConsequencePassportEnvelopeV2.from_mapping(envelope)
            envelope_mapping = typed_envelope.to_dict()
        except (TypeError, ValueError):
            return self._intervention(
                claimed, reason_code="passport.signer.envelope_invalid", now=now
            )

        if not self._pinned_verify(envelope_mapping):
            return self._intervention(
                claimed, reason_code="passport.self_verification_failed", now=now
            )

        try:
            record = self._issuance_ledger.persist_self_verified_envelope(
                tenant_id=claimed.tenant_id,
                intent_id=claimed.intent_id,
                worker_id=self._worker_id,
                lease_id=claimed.lease_id,
                envelope=envelope_mapping,
                now=now,
            )
        except (TimeoutError, ConnectionError, OSError):
            return self._retry(
                claimed, reason_code="passport.ledger.transient", now=now
            )
        except ValueError as exc:
            if str(exc) in {
                "consequence_passport_issuance.lease_not_owned",
                "consequence_passport_issuance.lease_expired",
            }:
                return self._lease_lost(claimed)
            # ``persist_self_verified_envelope`` itself records the same safe
            # intervention on a false ledger callback.  Read its durable
            # result before trying to finish again with a stale lease.
            current = self._current_intent(claimed)
            if current is not None and current.status == "INTERVENTION_REQUIRED":
                return self._result_from_intent(current)
            return self._intervention(
                claimed, reason_code="passport.envelope.persistence_failed", now=now
            )

        return ConsequencePassportIssuanceWorkerResultV1(
            status="ENVELOPE_RECORDED",
            tenant_id=claimed.tenant_id,
            intent_id=claimed.intent_id,
            action_id=claimed.action_id,
            attempt_count=claimed.attempt_count,
            envelope_id=record.envelope_id,
        )

    @staticmethod
    def _frozen_typed_payload(
        intent: ConsequencePassportIssuanceIntentV1,
    ) -> ConsequencePassportPayloadV2:
        """Reconstruct precisely the ledger's immutable, canonical payload."""

        decoded = decode_consequence_passport_json_v2(intent.canonical_payload_json)
        if canonical_consequence_passport_json_v2(decoded) != intent.canonical_payload_json:
            raise ValueError("consequence_passport_issuance_worker.frozen_payload_noncanonical")
        payload = ConsequencePassportPayloadV2.from_mapping(decoded)
        material = payload.to_dict()
        if (
            material.get("payload_hash") != intent.canonical_payload_hash
            or canonical_consequence_passport_json_v2(material)
            != intent.canonical_payload_json
        ):
            raise ValueError("consequence_passport_issuance_worker.frozen_payload_mismatch")
        return payload

    def _pinned_verify(self, envelope: Mapping[str, Any]) -> bool:
        try:
            return self._pinned_trust_verifier(envelope) is True
        except Exception:
            return False

    def _retry(
        self,
        intent: ConsequencePassportIssuanceIntentV1,
        *,
        reason_code: str,
        now: str | None,
    ) -> ConsequencePassportIssuanceWorkerResultV1:
        try:
            updated = self._issuance_ledger.record_retry(
                tenant_id=intent.tenant_id,
                intent_id=intent.intent_id,
                worker_id=self._worker_id,
                lease_id=intent.lease_id,
                reason_code=reason_code,
                retry_after_seconds=self._retry_after_seconds,
                now=now,
            )
        except ValueError as exc:
            if str(exc) in {
                "consequence_passport_issuance.lease_not_owned",
                "consequence_passport_issuance.lease_expired",
            }:
                return self._lease_lost(intent)
            raise
        return self._result_from_intent(updated, retry_reason_code=reason_code)

    def _intervention(
        self,
        intent: ConsequencePassportIssuanceIntentV1,
        *,
        reason_code: str,
        now: str | None,
    ) -> ConsequencePassportIssuanceWorkerResultV1:
        try:
            updated = self._issuance_ledger.record_intervention_required(
                tenant_id=intent.tenant_id,
                intent_id=intent.intent_id,
                worker_id=self._worker_id,
                lease_id=intent.lease_id,
                reason_code=reason_code,
                now=now,
            )
        except ValueError as exc:
            if str(exc) in {
                "consequence_passport_issuance.lease_not_owned",
                "consequence_passport_issuance.lease_expired",
            }:
                return self._lease_lost(intent)
            raise
        return self._result_from_intent(updated)

    def _current_intent(
        self, intent: ConsequencePassportIssuanceIntentV1
    ) -> ConsequencePassportIssuanceIntentV1 | None:
        try:
            return self._issuance_ledger.intent_for_tenant(
                tenant_id=intent.tenant_id, intent_id=intent.intent_id
            )
        except ValueError:
            return None

    @staticmethod
    def _result_from_intent(
        intent: ConsequencePassportIssuanceIntentV1,
        *,
        retry_reason_code: str = "",
    ) -> ConsequencePassportIssuanceWorkerResultV1:
        if intent.status not in {"RETRY_SCHEDULED", "INTERVENTION_REQUIRED"}:
            raise ValueError("consequence_passport_issuance_worker.result_state_invalid")
        return ConsequencePassportIssuanceWorkerResultV1(
            status=intent.status,
            tenant_id=intent.tenant_id,
            intent_id=intent.intent_id,
            action_id=intent.action_id,
            attempt_count=intent.attempt_count,
            reason_code=(
                intent.intervention_reason_code
                if intent.status == "INTERVENTION_REQUIRED"
                else retry_reason_code
            ),
        )

    @staticmethod
    def _lease_lost(
        intent: ConsequencePassportIssuanceIntentV1,
    ) -> ConsequencePassportIssuanceWorkerResultV1:
        return ConsequencePassportIssuanceWorkerResultV1(
            status="LEASE_LOST",
            tenant_id=intent.tenant_id,
            intent_id=intent.intent_id,
            action_id=intent.action_id,
            attempt_count=intent.attempt_count,
            reason_code="passport.lease.lost",
        )


__all__ = [
    "ConsequencePassportFrozenPayloadIssuerV2",
    "ConsequencePassportIssuanceWorkerResultV1",
    "RetryableConsequencePassportIssuanceError",
    "SQLiteConsequencePassportIssuanceWorkerV2",
]
