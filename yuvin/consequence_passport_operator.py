"""Narrow, secret-free operator projection for Consequence Passport v2.

This product boundary composes the existing selector-only SQLite issuer and
ledger.  It deliberately owns neither a signer nor an action transition
service: Passport requests can only queue a frozen issuance intent for an
already canonical ``VERIFIED`` action.
"""
from __future__ import annotations

import json
import re
from collections.abc import Mapping
from typing import Any

from yuvin.kernel.consequence_passport_issuance_ledger import (
    SQLiteConsequencePassportIssuanceLedger,
)
from yuvin.kernel.consequence_passport_issuance_service import (
    SQLiteConsequencePassportIssuanceServiceV2,
)
from yuvin.kernel.action_proposal_intake_contracts import sha256_payload


_COMMAND_ID = re.compile(r"^[A-Za-z][A-Za-z0-9._:-]{0,255}$")
_SENSITIVE_FIELD = re.compile(r"(?:private|secret|credential|password|access_token|refresh_token)", re.IGNORECASE)
_VIEWER_INTENT_FIELDS = (
    "schema_version",
    "intent_id",
    "action_id",
    "expected_state",
    "expected_verified_state_version",
    "assurance_profile_binding_hash",
    "assurance_profile_hash",
    "canonical_snapshot_hash",
    "canonical_payload_hash",
    "status",
    "attempt_count",
    "next_attempt_at",
    "completed_at",
    "intervention_reason_code",
    "created_at",
    "updated_at",
)
_OPERATION_STATUSES = (
    "QUEUED",
    "CLAIMED",
    "RETRY_SCHEDULED",
    "ENVELOPE_RECORDED",
    "INTERVENTION_REQUIRED",
)


class ConsequencePassportOperatorError(ValueError):
    """Stable, safe product-surface error without backing payload details."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(f"consequence_passport_operator.{code}")


def secret_free_projection(value: Any) -> Any:
    """Remove secret-shaped fields from operator responses defensively."""

    if isinstance(value, Mapping):
        return {
            str(key): secret_free_projection(item)
            for key, item in value.items()
            if (
                not _SENSITIVE_FIELD.search(str(key))
                or (
                    str(key) in {"contains_credentials", "contains_private_key"}
                    and item is False
                )
            )
        }
    if isinstance(value, list):
        return [secret_free_projection(item) for item in value]
    if isinstance(value, tuple):
        return [secret_free_projection(item) for item in value]
    return value


class ConsequencePassportOperatorService:
    """Tenant-scoped issue/read/export façade over one canonical SQLite domain."""

    def __init__(
        self,
        *,
        issuance_service: SQLiteConsequencePassportIssuanceServiceV2,
        issuance_ledger: SQLiteConsequencePassportIssuanceLedger,
        command_journal: Any,
        assurance_level: str,
    ) -> None:
        if not isinstance(issuance_service, SQLiteConsequencePassportIssuanceServiceV2):
            raise TypeError("consequence_passport_operator.issuance_service_required")
        if not isinstance(issuance_ledger, SQLiteConsequencePassportIssuanceLedger):
            raise TypeError("consequence_passport_operator.issuance_ledger_required")
        if assurance_level not in {"development", "managed"}:
            raise ValueError("consequence_passport_operator.assurance_level_invalid")
        if getattr(issuance_service, "_issuance_ledger", None) is not issuance_ledger:
            raise ValueError("consequence_passport_operator.issuance_ledger_mismatch")
        if not callable(getattr(command_journal, "reserve", None)) or not callable(
            getattr(command_journal, "replace_result", None)
        ):
            raise TypeError("consequence_passport_operator.command_journal_required")
        self._issuance_service = issuance_service
        self._issuance_ledger = issuance_ledger
        self._command_journal = command_journal
        self._assurance_level = assurance_level

    @property
    def action_transition_authority(self) -> bool:
        return False

    def request(
        self,
        *,
        tenant_id: str,
        action_id: str,
        expected_state_version: int,
        command_id: str,
    ) -> dict[str, Any]:
        command = str(command_id or "").strip()
        if not _COMMAND_ID.fullmatch(command):
            raise ConsequencePassportOperatorError("command_id_invalid")
        fingerprint = sha256_payload(
            {
                "command": "consequence_passport_request",
                "action_id": str(action_id),
                "expected_state_version": expected_state_version,
            }
        )
        reservation = {
            "schema_version": "yuvin.consequence_passport_request_reservation.v1",
            "command_id": command,
            "pending": True,
            "executed": False,
            "action_transitioned": False,
        }
        try:
            existing, created = self._command_journal.reserve(
                tenant_id=str(tenant_id),
                command_id=command,
                fingerprint=fingerprint,
                result=reservation,
            )
        except ValueError as exc:
            raise ConsequencePassportOperatorError("command_id_conflict") from exc
        if not created:
            if bool(existing.result.get("pending")):
                raise ConsequencePassportOperatorError("command_in_progress")
            return self._request_result_view(existing.result)
        try:
            intent = self._issuance_service.request_issuance(
                tenant_id=tenant_id,
                action_id=action_id,
                expected_state_version=expected_state_version,
            )
        except Exception as exc:
            failure = {
                "schema_version": "yuvin.consequence_passport_request_result.v1",
                "command_id": command,
                "pending": False,
                "error": "issuance_request_rejected",
                "executed": False,
                "action_transitioned": False,
            }
            self._command_journal.replace_result(
                tenant_id=str(tenant_id), command_id=command, fingerprint=fingerprint, result=failure
            )
            raise ConsequencePassportOperatorError("issuance_request_rejected") from exc
        result = self._request_result_view(
            {
                "command_id": command,
                "issuance_intent": self._viewer_intent(intent),
                "executed": False,
                "action_transitioned": False,
            }
        )
        try:
            return self._request_result_view(
                self._command_journal.replace_result(
                    tenant_id=str(tenant_id), command_id=command, fingerprint=fingerprint, result=result
                ).result
            )
        except ValueError as exc:
            raise ConsequencePassportOperatorError("command_id_conflict") from exc

    def status(self, *, tenant_id: str, intent_id: str) -> dict[str, Any]:
        intent = self._intent(tenant_id=tenant_id, intent_id=intent_id)
        envelope = self._envelope_or_none(tenant_id=tenant_id, intent_id=intent.intent_id)
        return secret_free_projection(
            {
                "intent": self._viewer_intent(intent),
                "envelope_available": envelope is not None,
                "envelope": envelope.to_dict() if envelope is not None else None,
                "assurance": self._assurance(),
                "executed": False,
                "action_transitioned": False,
            }
        )

    def action_passport_status(
        self,
        *,
        tenant_id: str,
        action_id: str,
        canonical_state: str,
        canonical_state_version: int,
    ) -> dict[str, Any]:
        """Project Passport evidence for one already-authoritative action view.

        The caller supplies state only after resolving it through the canonical
        action query.  This remains a read model: it cannot request a signer,
        move an action, or infer an arbitrary intent when history is ambiguous.
        """

        tenant = str(tenant_id or "").strip()
        action = str(action_id or "").strip()
        state = str(canonical_state or "").strip().upper()
        try:
            version = int(canonical_state_version)
        except (TypeError, ValueError) as exc:
            raise ConsequencePassportOperatorError("canonical_state_version_invalid") from exc
        if state != "VERIFIED":
            return {
                "availability": "not_eligible",
                "reason_code": "canonical_action_not_verified",
                "intent": None,
                "envelope": {"available": False, "key_status": "unavailable", "self_verified_at": ""},
                "assurance": self._assurance(),
                "executed": False,
                "action_transitioned": False,
            }
        try:
            intent = self._issuance_ledger.intent_for_action_version(
                tenant_id=tenant,
                action_id=action,
                expected_verified_state_version=version,
            )
        except ValueError as exc:
            if "action_version_ambiguous" in str(exc):
                raise ConsequencePassportOperatorError("action_version_ambiguous") from exc
            raise ConsequencePassportOperatorError("action_selector_invalid") from exc
        if intent is None:
            return {
                "availability": "not_requested",
                "reason_code": "issuance_not_requested",
                "intent": None,
                "envelope": {"available": False, "key_status": "unavailable", "self_verified_at": ""},
                "assurance": self._assurance(),
                "executed": False,
                "action_transitioned": False,
            }
        envelope = self._envelope_or_none(tenant_id=tenant, intent_id=intent.intent_id)
        return secret_free_projection(
            {
                "availability": "available",
                "reason_code": "",
                "intent": self._viewer_intent(intent),
                "envelope": {
                    "available": envelope is not None,
                    "envelope_id": envelope.envelope_id if envelope is not None else "",
                    "self_verified_at": envelope.self_verified_at if envelope is not None else "",
                    "key_status": "development_key" if envelope is not None else "unavailable",
                },
                "assurance": self._assurance(),
                "executed": False,
                "action_transitioned": False,
            }
        )

    def operations(self, *, tenant_id: str) -> dict[str, Any]:
        """Return advisory Passport queue posture; this is not monitoring control."""

        try:
            metrics = self._issuance_ledger.operations_for_tenant(tenant_id=tenant_id)
        except Exception as exc:
            raise ConsequencePassportOperatorError("operations_unavailable") from exc
        alerts = ["development_assurance_only", "unpublished_trust_bundle"]
        if int(metrics.get("retry_count") or 0) > 0:
            alerts.append("issuance_retry")
        if int(metrics.get("intervention_count") or 0) > 0:
            alerts.append("issuance_intervention_required")
        return secret_free_projection(
            {
                "tenant_id": str(tenant_id),
                **self._operations_view(metrics),
                "alerts": alerts,
                "assurance": self._assurance(),
                "executed": False,
                "action_transitioned": False,
            }
        )

    def download(self, *, tenant_id: str, intent_id: str) -> dict[str, Any]:
        envelope = self._envelope(tenant_id=tenant_id, intent_id=intent_id)
        try:
            decoded = json.loads(envelope.canonical_envelope_json)
        except (TypeError, ValueError) as exc:
            raise ConsequencePassportOperatorError("envelope_invalid") from exc
        if not isinstance(decoded, dict):
            raise ConsequencePassportOperatorError("envelope_invalid")
        # A valid v2 envelope is already secret-free.  Never "sanitize" an
        # artifact during export: that would silently alter an immutable
        # signed document.  Fail closed if a compromised record is shaped like
        # it could contain a secret instead.
        if secret_free_projection(decoded) != decoded:
            raise ConsequencePassportOperatorError("envelope_secret_like_field")
        return decoded

    def trust_bundle_status(self, *, tenant_id: str) -> dict[str, Any]:
        # Trust publication is not configured in this development-only CP9
        # slice.  Do not synthesize a key, expose a raw key, or imply managed
        # proof simply because an earlier envelope might reference a bundle.
        return {
            "tenant_id": str(tenant_id),
            "published": False,
            "key_count": 0,
            "keys": [],
            "assurance": self._assurance(),
            "plain_reason": "No published managed trust bundle is configured for this development Passport surface.",
            "executed": False,
        }

    def mcp_status(self, *, tenant_id: str) -> dict[str, Any]:
        return {
            "tenant_id": str(tenant_id),
            "issuance_surface": "operator_only",
            "mcp_issuance_available": False,
            "mcp_signing_available": False,
            "assurance": self._assurance(),
            "executed": False,
            "plain_reason": "MCP can read Passport service status only; issuance and signing remain unavailable to MCP clients.",
        }

    def _assurance(self) -> dict[str, Any]:
        return {
            "level": self._assurance_level,
            "managed": self._assurance_level == "managed",
            "development_signature_not_managed_proof": self._assurance_level == "development",
        }

    @staticmethod
    def _viewer_intent(intent: Any) -> dict[str, Any]:
        """Return an explicit evidence allowlist, excluding worker control state.

        The durable intent contains lease/fence ownership needed only by the
        issuance worker. Reader projections must not gain those fields through
        a broad serializer or a name-based redaction policy.
        """

        return ConsequencePassportOperatorService._viewer_intent_mapping(dict(intent.to_dict()))

    @staticmethod
    def _viewer_intent_mapping(source: Mapping[str, Any]) -> dict[str, Any]:
        return {field: source.get(field) for field in _VIEWER_INTENT_FIELDS}

    def _request_result_view(self, result: Mapping[str, Any]) -> dict[str, Any]:
        """Project current or legacy command-journal data through allowlists."""

        source = dict(result or {})
        projection: dict[str, Any] = {
            "command_id": str(source.get("command_id") or ""),
            "assurance": self._assurance(),
            "executed": False,
            "action_transitioned": False,
        }
        issuance_intent = source.get("issuance_intent")
        if isinstance(issuance_intent, Mapping):
            projection["issuance_intent"] = self._viewer_intent_mapping(issuance_intent)
        if "schema_version" in source:
            projection["schema_version"] = str(source.get("schema_version") or "")
        if "pending" in source:
            projection["pending"] = bool(source.get("pending"))
        if "error" in source:
            projection["error"] = str(source.get("error") or "")
        return projection

    @staticmethod
    def _operations_view(metrics: Mapping[str, Any]) -> dict[str, Any]:
        """Select the fixed advisory metrics contract, never a ledger row."""

        status_counts = dict(metrics.get("status_counts") or {})
        oldest_pending = dict(metrics.get("oldest_pending") or {})
        reason_counts = dict(metrics.get("reason_code_counts") or {})
        return {
            "status_counts": {status: int(status_counts.get(status) or 0) for status in _OPERATION_STATUSES},
            "oldest_pending": {
                "created_at": str(oldest_pending.get("created_at") or ""),
                "age_seconds": oldest_pending.get("age_seconds"),
            },
            "envelope_count": int(metrics.get("envelope_count") or 0),
            "retry_count": int(metrics.get("retry_count") or 0),
            "intervention_count": int(metrics.get("intervention_count") or 0),
            "reason_code_counts": {
                str(reason): int(count or 0)
                for reason, count in sorted(reason_counts.items())
            },
        }

    def _intent(self, *, tenant_id: str, intent_id: str):
        try:
            return self._issuance_ledger.intent_for_tenant(tenant_id=tenant_id, intent_id=intent_id)
        except Exception as exc:
            raise ConsequencePassportOperatorError("intent_not_found") from exc

    def _envelope_or_none(self, *, tenant_id: str, intent_id: str):
        try:
            return self._issuance_ledger.envelope_for_tenant(tenant_id=tenant_id, intent_id=intent_id)
        except Exception as exc:
            if "envelope_missing" in str(exc):
                return None
            raise ConsequencePassportOperatorError("intent_not_found") from exc

    def _envelope(self, *, tenant_id: str, intent_id: str):
        self._intent(tenant_id=tenant_id, intent_id=intent_id)
        envelope = self._envelope_or_none(tenant_id=tenant_id, intent_id=intent_id)
        if envelope is None:
            raise ConsequencePassportOperatorError("envelope_not_available")
        return envelope


__all__ = [
    "ConsequencePassportOperatorError",
    "ConsequencePassportOperatorService",
    "secret_free_projection",
]
