"""Server-issued console command descriptors for API v2 action commands.

The descriptor is a short-lived server capability for submitting one exact
browser command. It is not a state transition and it never executes a
connector. Execution remains delegated to the canonical action command service.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from yuvin.kernel.action_command_contracts import ActionCommandKind, TrustedActionPrincipal
from yuvin.kernel.action_read_models import CanonicalActionView, canonical_payload_hash
from yuvin.kernel.stable_identity import stable_id


CONSOLE_COMMAND_DESCRIPTOR_SCHEMA_VERSION = "yuvin.console_command_descriptor.v1"
CONSOLE_SESSION_CONTEXT_SCHEMA_VERSION = "yuvin.console_session_context.v1"
CONSOLE_CAPABILITY_PROJECTION_SCHEMA_VERSION = "yuvin.console_capability_projection.v1"
DEFAULT_DESCRIPTOR_TTL_SECONDS = 300

_ROLE_BY_COMMAND: dict[str, str] = {
    ActionCommandKind.ADMIT_EVIDENCE.value: "evidence_verifier",
    ActionCommandKind.APPROVE.value: "authority",
    ActionCommandKind.DENY.value: "operator_command",
    ActionCommandKind.CANCEL.value: "operator_command",
    ActionCommandKind.REQUEST_PROOF.value: "operator_command",
    ActionCommandKind.RETRY_READBACK.value: "operator_command",
    ActionCommandKind.START_COMPENSATION.value: "operator_command",
}

_RISK_BY_COMMAND: dict[str, str] = {
    ActionCommandKind.ADMIT_EVIDENCE.value: "medium",
    ActionCommandKind.APPROVE.value: "high",
    ActionCommandKind.DENY.value: "medium",
    ActionCommandKind.CANCEL.value: "medium",
    ActionCommandKind.REQUEST_PROOF.value: "low",
    ActionCommandKind.RETRY_READBACK.value: "medium",
    ActionCommandKind.START_COMPENSATION.value: "high",
}


def required_role_for_action_command(command: str) -> str:
    return str(_ROLE_BY_COMMAND.get(str(command or "").strip()) or "")


def principal_can_issue_action_command(
    actor: TrustedActionPrincipal,
    command: str,
) -> bool:
    required_role = required_role_for_action_command(command)
    return bool(required_role and actor.has_role(required_role))

_ALLOWED_INPUT_KEYS = ("note", "reason", "evidence_refs")


class ConsoleCommandDescriptorError(RuntimeError):
    def __init__(self, code: str, message: str, *, status_code: int = 409) -> None:
        super().__init__(message)
        self.code = code
        self.status_code = int(status_code)
        self.executed = False


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_iso(value: Any) -> datetime:
    text = str(value or "").strip()
    if not text:
        raise ValueError("timestamp is required")
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _configured_secret() -> bytes:
    configured = os.environ.get("YUVIN_CONSOLE_COMMAND_DESCRIPTOR_SECRET")
    return configured.encode("utf-8") if configured else b""


def _signature(secret: bytes, descriptor_hash: str) -> str:
    digest = hmac.new(secret, descriptor_hash.encode("utf-8"), hashlib.sha256).hexdigest()
    return "sha256:" + digest


def _without_integrity(payload: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in payload.items() if key not in {"descriptor_hash", "signature"}}


def _expected_hash(payload: dict[str, Any]) -> str:
    return canonical_payload_hash(_without_integrity(payload))


def _identity_hash(view: CanonicalActionView) -> str:
    return canonical_payload_hash(view.identity.to_dict())


def _descriptor_hash(view: CanonicalActionView) -> str:
    return str(view.descriptor.descriptor_hash if view.descriptor is not None else "")


@dataclass(frozen=True)
class ConsoleSessionContextV1:
    tenant_id: str
    environment: str
    principal_id: str
    roles: tuple[str, ...]
    authentication_strength: str = "trusted_server_resolved"
    active_profile_id: str = ""
    schema_version: str = CONSOLE_SESSION_CONTEXT_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "tenant_id": self.tenant_id,
            "environment": self.environment,
            "principal_id": self.principal_id,
            "roles": list(self.roles),
            "authentication_strength": self.authentication_strength,
            "active_profile_id": self.active_profile_id,
        }


@dataclass(frozen=True)
class ConsoleCapabilityProjectionV1:
    session: ConsoleSessionContextV1
    allowed_action_commands: tuple[str, ...] = ()
    visible_navigation: tuple[str, ...] = ()
    feature_gates: dict[str, bool] = field(default_factory=dict)
    schema_version: str = CONSOLE_CAPABILITY_PROJECTION_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "session": self.session.to_dict(),
            "allowed_action_commands": list(self.allowed_action_commands),
            "visible_navigation": list(self.visible_navigation),
            "feature_gates": dict(self.feature_gates),
        }


class ConsoleCommandDescriptorIssuer:
    def __init__(
        self,
        *,
        secret: bytes | None = None,
        allow_local_fallback: bool = False,
        ttl_seconds: int = DEFAULT_DESCRIPTOR_TTL_SECONDS,
    ) -> None:
        configured = secret if secret is not None else _configured_secret()
        if not configured:
            if not allow_local_fallback:
                raise ConsoleCommandDescriptorError(
                    "console_descriptor_trust_root_missing",
                    "A deployment-backed console descriptor signing key is required.",
                    status_code=503,
                )
            configured = secrets.token_bytes(32)
        if not isinstance(configured, bytes) or len(configured) < 32:
            raise ConsoleCommandDescriptorError(
                "console_descriptor_signing_key_invalid",
                "The console descriptor signing key must contain at least 32 bytes.",
                status_code=503,
            )
        self._secret = configured
        self._ttl_seconds = max(30, int(ttl_seconds or DEFAULT_DESCRIPTOR_TTL_SECONDS))

    def session_context(
        self,
        *,
        actor: TrustedActionPrincipal,
        environment: str,
        active_profile_id: str = "",
    ) -> ConsoleSessionContextV1:
        return ConsoleSessionContextV1(
            tenant_id=actor.tenant_id,
            environment=str(environment or "development"),
            principal_id=actor.principal_id,
            roles=tuple(actor.roles),
            active_profile_id=str(active_profile_id or ""),
        )

    def capabilities(
        self,
        *,
        actor: TrustedActionPrincipal,
        environment: str,
        active_profile_id: str = "",
    ) -> ConsoleCapabilityProjectionV1:
        allowed = tuple(
            command
            for command in _ROLE_BY_COMMAND
            if principal_can_issue_action_command(actor, command)
        )
        return ConsoleCapabilityProjectionV1(
            session=self.session_context(
                actor=actor,
                environment=environment,
                active_profile_id=active_profile_id,
            ),
            allowed_action_commands=allowed,
            visible_navigation=(
                "home",
                "work_queue",
                "governed_actions",
                "guardrails",
                "integrations",
                "audit",
                "operations",
                "developer",
            ),
            feature_gates={"browser_action_commands": True, "old_console_retirement": True},
        )

    def issue(
        self,
        *,
        view: CanonicalActionView,
        actor: TrustedActionPrincipal,
        command: str,
        environment: str,
        idempotency_key: str = "",
        issued_at: datetime | None = None,
    ) -> dict[str, Any]:
        command = str(command or "").strip()
        if command not in view.available_commands:
            raise ConsoleCommandDescriptorError(
                "command_descriptor_unavailable",
                f"command is not available for this canonical action state: {command}",
                status_code=409,
            )
        required_role = required_role_for_action_command(command)
        if not required_role:
            raise ConsoleCommandDescriptorError(
                "command_descriptor_unknown_command",
                f"unknown action command: {command}",
                status_code=400,
            )
        if view.identity.tenant_id != actor.tenant_id:
            raise ConsoleCommandDescriptorError(
                "command_descriptor_tenant_mismatch",
                "trusted principal tenant does not match the action tenant",
                status_code=403,
            )
        if not actor.has_role(required_role):
            raise ConsoleCommandDescriptorError(
                "command_descriptor_role_required",
                f"command requires role: {required_role}",
                status_code=403,
            )
        issued = issued_at or _now()
        expires = issued + timedelta(seconds=self._ttl_seconds)
        command_id = str(idempotency_key or "").strip()
        if not command_id:
            command_id = stable_id(
                "console_cmd",
                {
                    "tenant_id": actor.tenant_id,
                    "principal_id": actor.principal_id,
                    "action_id": view.identity.action_id,
                    "command": command,
                    "state": view.record.state.value,
                    "state_version": view.record.state_version,
                    "issued_at": _iso(issued),
                },
                n=24,
            )
        descriptor_seed = {
            "tenant_id": actor.tenant_id,
            "environment": str(environment or "development"),
            "principal_id": actor.principal_id,
            "action_id": view.identity.action_id,
            "command": command,
            "state": view.record.state.value,
            "state_version": view.record.state_version,
            "idempotency_key": command_id,
            "issued_at": _iso(issued),
        }
        payload = {
            "schema_version": CONSOLE_COMMAND_DESCRIPTOR_SCHEMA_VERSION,
            "descriptor_id": stable_id("console_descriptor", descriptor_seed, n=24),
            "tenant_id": actor.tenant_id,
            "environment": str(environment or "development"),
            "action_id": view.identity.action_id,
            "command": command,
            "expected_canonical_state": view.record.state.value,
            "expected_state": view.record.state.value,
            "state_version": int(view.record.state_version),
            "expected_state_version": int(view.record.state_version),
            "action_identity_hash": _identity_hash(view),
            "action_descriptor_hash": _descriptor_hash(view),
            "policy_revision": "",
            "approval_route_revision": "",
            "connector_or_effect_identity": "",
            "principal_id": actor.principal_id,
            "required_role": required_role,
            "allowed_input_schema": {
                "type": "object",
                "additional_properties": False,
                "allowed_keys": list(_ALLOWED_INPUT_KEYS),
            },
            "risk_class": _RISK_BY_COMMAND.get(command, "medium"),
            "confirmation_required": command in {ActionCommandKind.APPROVE.value, ActionCommandKind.START_COMPENSATION.value},
            "step_up_required": False,
            "issued_at": _iso(issued),
            "expires_at": _iso(expires),
            "single_use_or_replay_semantics": "idempotent_replay_by_command_id",
            "idempotency_key": command_id,
            "issued_by": "yuvin_console_command_descriptor_issuer",
        }
        descriptor_hash = _expected_hash(payload)
        payload["descriptor_hash"] = descriptor_hash
        payload["signature"] = _signature(self._secret, descriptor_hash)
        return payload

    def validate(
        self,
        *,
        descriptor: Any,
        view: CanonicalActionView,
        actor: TrustedActionPrincipal,
        command: str,
        action_id: str,
        idempotency_key: str,
        environment: str,
        command_payload: dict[str, Any] | None = None,
        replay_entry_exists: bool = False,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        if not isinstance(descriptor, dict):
            raise ConsoleCommandDescriptorError(
                "command_descriptor_required",
                "API v2 action commands require a server-issued command_descriptor.",
                status_code=400,
            )
        if descriptor.get("schema_version") != CONSOLE_COMMAND_DESCRIPTOR_SCHEMA_VERSION:
            raise ConsoleCommandDescriptorError(
                "command_descriptor_untrusted",
                "The command descriptor was not issued by the Consequence Layer console descriptor service.",
            )
        descriptor_hash = str(descriptor.get("descriptor_hash") or "")
        signature = str(descriptor.get("signature") or "")
        if not descriptor_hash or not signature:
            raise ConsoleCommandDescriptorError(
                "command_descriptor_untrusted",
                "The command descriptor is missing server integrity fields.",
            )
        expected_hash = _expected_hash(descriptor)
        if descriptor_hash != expected_hash:
            raise ConsoleCommandDescriptorError(
                "command_descriptor_hash_mismatch",
                "The command descriptor hash does not match its payload.",
            )
        if not hmac.compare_digest(signature, _signature(self._secret, descriptor_hash)):
            raise ConsoleCommandDescriptorError(
                "command_descriptor_signature_mismatch",
                "The command descriptor signature is not valid for this server.",
            )
        mismatches = []
        if str(descriptor.get("tenant_id") or "") != actor.tenant_id:
            mismatches.append("tenant_id")
        if str(descriptor.get("environment") or "") != str(environment or "development"):
            mismatches.append("environment")
        if str(descriptor.get("action_id") or "") != str(action_id or ""):
            mismatches.append("action_id")
        if str(descriptor.get("command") or "") != str(command or ""):
            mismatches.append("command")
        if str(descriptor.get("idempotency_key") or "") != str(idempotency_key or ""):
            mismatches.append("idempotency_key")
        if mismatches:
            raise ConsoleCommandDescriptorError(
                "command_descriptor_mismatch",
                "The command descriptor does not match the requested action, command, tenant, environment, or idempotency key.",
            )
        if str(descriptor.get("principal_id") or "") != actor.principal_id:
            raise ConsoleCommandDescriptorError(
                "command_descriptor_principal_mismatch",
                "The command descriptor was issued to a different trusted principal.",
                status_code=403,
            )
        required_role = str(descriptor.get("required_role") or "")
        if not required_role or not actor.has_role(required_role):
            raise ConsoleCommandDescriptorError(
                "command_descriptor_role_required",
                "The trusted principal no longer has the descriptor's required role.",
                status_code=403,
            )
        expires = _parse_iso(descriptor.get("expires_at"))
        if (now or _now()) > expires:
            raise ConsoleCommandDescriptorError(
                "command_descriptor_expired",
                "The command descriptor expired before the command was submitted.",
            )
        input_payload = dict(command_payload or {})
        unexpected = sorted(set(input_payload) - set(_ALLOWED_INPUT_KEYS))
        if unexpected:
            raise ConsoleCommandDescriptorError(
                "command_descriptor_input_mismatch",
                "The command payload contains fields outside the descriptor input schema.",
            )
        if replay_entry_exists:
            return dict(descriptor)
        stale = []
        if str(descriptor.get("expected_state") or "") != view.record.state.value:
            stale.append("expected_state")
        try:
            if int(descriptor.get("expected_state_version")) != int(view.record.state_version):
                stale.append("expected_state_version")
        except Exception:
            stale.append("expected_state_version")
        if str(descriptor.get("action_identity_hash") or "") != _identity_hash(view):
            stale.append("action_identity_hash")
        if str(descriptor.get("action_descriptor_hash") or "") != _descriptor_hash(view):
            stale.append("action_descriptor_hash")
        if stale:
            raise ConsoleCommandDescriptorError(
                "command_descriptor_stale",
                "The command descriptor no longer matches canonical action state.",
            )
        return dict(descriptor)


def command_descriptor_http_error(exc: ConsoleCommandDescriptorError) -> dict[str, Any]:
    return {
        "error": exc.code,
        "plain_reason": str(exc),
        "executed": False,
    }


__all__ = [
    "CONSOLE_CAPABILITY_PROJECTION_SCHEMA_VERSION",
    "CONSOLE_COMMAND_DESCRIPTOR_SCHEMA_VERSION",
    "CONSOLE_SESSION_CONTEXT_SCHEMA_VERSION",
    "ConsoleCapabilityProjectionV1",
    "ConsoleCommandDescriptorError",
    "ConsoleCommandDescriptorIssuer",
    "ConsoleSessionContextV1",
    "command_descriptor_http_error",
    "principal_can_issue_action_command",
    "required_role_for_action_command",
]
