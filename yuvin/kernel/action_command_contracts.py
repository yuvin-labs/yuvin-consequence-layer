"""Phase 5 public action command contracts."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from yuvin.kernel.action_lifecycle import ActionState, normalize_action_state
from yuvin.kernel.action_read_models import canonical_payload_hash


ACTION_COMMAND_CONTRACT_SCHEMA_VERSION = "yuvin.action_command.v1"


class ActionCommandKind(str, Enum):
    ADMIT_EVIDENCE = "admit_evidence"
    APPROVE = "approve"
    DENY = "deny"
    CANCEL = "cancel"
    REQUEST_PROOF = "request_proof"
    RETRY_READBACK = "retry_readback"
    START_COMPENSATION = "start_compensation"


_FORBIDDEN_PAYLOAD_MARKERS = {
    "actor",
    "actorid",
    "state",
    "expectedstate",
    "expectedstateversion",
    "canonicalstate",
    "canonicalactionstate",
    "stateversion",
    "tostate",
    "tenant",
    "tenantid",
    "scope",
    "scopeid",
    "principal",
    "principalid",
    "role",
    "roles",
    "authority",
    "authorityrole",
    "authorization",
    "authorizationstatus",
    "authorized",
    "target",
    "targetid",
    "parameters",
    "params",
    "effect",
    "effectid",
    "effectidentity",
    "effecttoken",
    "semanticlock",
    "connectorattempt",
    "connectorattemptstatus",
    "readback",
    "readbackresult",
    "verificationstatus",
    "verified",
    "settlementresult",
    "compensationresult",
    "completed",
    "successful",
}
_ALLOWED_COMMAND_KEYS = {
    "action_id",
    "command",
    "idempotency_key",
    "command_id",
    "expected_state",
    "expected_state_version",
    "note",
    "reason",
    "evidence_refs",
    "display_operator",
}


def _marker(value: Any) -> str:
    return str(value or "").strip().lower().replace("-", "").replace("_", "").replace(" ", "")


def _forbidden_paths(value: Any, *, path: str = "", depth: int = 0) -> tuple[str, ...]:
    if depth > 16:
        return (path or "<root>",)
    paths: list[str] = []
    if isinstance(value, Mapping):
        for key, item in value.items():
            text_key = str(key or "")
            item_path = f"{path}.{text_key}" if path else text_key
            compact = _marker(key)
            allowed_root_contract_field = depth == 0 and not path and text_key in _ALLOWED_COMMAND_KEYS
            if compact in _FORBIDDEN_PAYLOAD_MARKERS and not allowed_root_contract_field:
                paths.append(item_path)
            paths.extend(_forbidden_paths(item, path=item_path, depth=depth + 1))
    elif isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            paths.extend(_forbidden_paths(item, path=f"{path}[{index}]", depth=depth + 1))
    return tuple(dict.fromkeys(paths))


@dataclass(frozen=True)
class TrustedActionPrincipal:
    tenant_id: str
    principal_id: str
    roles: tuple[str, ...]
    display_name: str = ""
    identity_provider_id: str = ""
    identity_session_hash: str = ""
    identity_jti_hash: str = ""
    acr: str = ""
    amr: tuple[str, ...] = ()
    auth_time: str = ""
    trust_source: str = ""
    schema_version: str = ACTION_COMMAND_CONTRACT_SCHEMA_VERSION

    def __post_init__(self) -> None:
        for field_name in ("tenant_id", "principal_id"):
            value = str(getattr(self, field_name) or "").strip()
            if not value:
                raise ValueError(f"{field_name} is required")
            object.__setattr__(self, field_name, value)
        roles = tuple(str(role or "").strip() for role in self.roles or () if str(role or "").strip())
        if not roles:
            raise ValueError("roles are required")
        object.__setattr__(self, "roles", roles)
        object.__setattr__(self, "display_name", str(self.display_name or "").strip())
        for field_name in (
            "identity_provider_id",
            "identity_session_hash",
            "identity_jti_hash",
            "acr",
            "auth_time",
            "trust_source",
        ):
            object.__setattr__(self, field_name, str(getattr(self, field_name) or "").strip())
        object.__setattr__(
            self,
            "amr",
            tuple(
                sorted(
                    set(
                        str(value or "").strip()
                        for value in self.amr or ()
                        if str(value or "").strip()
                    )
                )
            ),
        )

    def has_role(self, *roles: str) -> bool:
        return not set(str(role) for role in roles).isdisjoint(set(self.roles))

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "tenant_id": self.tenant_id,
            "principal_id": self.principal_id,
            "roles": list(self.roles),
            "display_name": self.display_name,
            "identity_provider_id": self.identity_provider_id,
            "identity_session_hash": self.identity_session_hash,
            "identity_jti_hash": self.identity_jti_hash,
            "acr": self.acr,
            "amr": list(self.amr),
            "auth_time": self.auth_time,
            "trust_source": self.trust_source,
        }


@dataclass(frozen=True)
class ActionCommandRequest:
    action_id: str
    command: ActionCommandKind | str
    expected_state: ActionState | str
    expected_state_version: int
    command_id: str
    actor: TrustedActionPrincipal
    note: str = ""
    evidence_refs: tuple[str, ...] = ()
    raw_payload_hash: str = ""
    schema_version: str = ACTION_COMMAND_CONTRACT_SCHEMA_VERSION

    def __post_init__(self) -> None:
        action_id = str(self.action_id or "").strip()
        command_id = str(self.command_id or "").strip()
        if not action_id:
            raise ValueError("action_id is required")
        if not command_id:
            raise ValueError("command_id is required")
        command = self.command if isinstance(self.command, ActionCommandKind) else ActionCommandKind(str(self.command or ""))
        expected_state = normalize_action_state(self.expected_state)
        if int(self.expected_state_version) < 1:
            raise ValueError("expected_state_version must be positive")
        if not isinstance(self.actor, TrustedActionPrincipal):
            raise TypeError("actor must be TrustedActionPrincipal")
        object.__setattr__(self, "action_id", action_id)
        object.__setattr__(self, "command_id", command_id)
        object.__setattr__(self, "command", command)
        object.__setattr__(self, "expected_state", expected_state)
        object.__setattr__(self, "expected_state_version", int(self.expected_state_version))
        object.__setattr__(self, "note", str(self.note or "")[:2000])
        object.__setattr__(self, "evidence_refs", tuple(str(item or "").strip() for item in self.evidence_refs or () if str(item or "").strip())[:32])
        if not self.raw_payload_hash:
            object.__setattr__(self, "raw_payload_hash", canonical_payload_hash(self.to_dict(include_actor=True, include_hash=False)))

    @property
    def tenant_id(self) -> str:
        return self.actor.tenant_id

    def to_dict(self, *, include_actor: bool = True, include_hash: bool = True) -> dict[str, Any]:
        payload = {
            "schema_version": self.schema_version,
            "tenant_id": self.tenant_id,
            "action_id": self.action_id,
            "command": self.command.value,
            "expected_state": self.expected_state.value,
            "expected_state_version": self.expected_state_version,
            "command_id": self.command_id,
            "note": self.note,
            "evidence_refs": list(self.evidence_refs),
        }
        if include_actor:
            payload["actor"] = self.actor.to_dict()
        if include_hash:
            payload["raw_payload_hash"] = self.raw_payload_hash
        return payload


def parse_action_command_payload(
    payload: Mapping[str, Any],
    *,
    actor: TrustedActionPrincipal,
    action_id: str = "",
    command: str = "",
    command_id: str = "",
) -> ActionCommandRequest:
    body = dict(payload or {})
    forbidden = _forbidden_paths(body)
    if forbidden:
        raise ValueError(f"forbidden command payload field(s): {', '.join(forbidden)}")
    resolved_action_id = action_id or str(body.get("action_id") or "").strip()
    resolved_command = command or str(body.get("command") or "").strip()
    resolved_command_id = command_id or str(body.get("idempotency_key") or body.get("command_id") or "").strip()
    if "expected_state" not in body:
        raise ValueError("expected_state is required")
    if "expected_state_version" not in body:
        raise ValueError("expected_state_version is required")
    return ActionCommandRequest(
        action_id=resolved_action_id,
        command=resolved_command,
        expected_state=body.get("expected_state"),
        expected_state_version=int(body.get("expected_state_version")),
        command_id=resolved_command_id,
        actor=actor,
        note=str(body.get("note") or body.get("reason") or ""),
        evidence_refs=tuple(body.get("evidence_refs") or ()),
        raw_payload_hash=canonical_payload_hash(body),
    )


__all__ = [
    "ACTION_COMMAND_CONTRACT_SCHEMA_VERSION",
    "ActionCommandKind",
    "ActionCommandRequest",
    "TrustedActionPrincipal",
    "parse_action_command_payload",
]
