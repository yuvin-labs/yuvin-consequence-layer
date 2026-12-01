"""Canonical Yuvin Connector Platform v2 definitions and compiler.

This module is a build/control-plane surface. It compiles strict connector
definitions into the existing kernel-facing Phase 9 contract snapshots and
ConnectorBundleV1. It does not authorize, reserve, dispatch, read back, or
transition canonical actions.
"""
from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, fields
from pathlib import Path
from typing import Any

import yaml

from yuvin.kernel.action_proposal_intake_contracts import (
    ConnectorActionContractSnapshotV2,
    canonical_json,
    sha256_payload,
)
from yuvin.kernel.connector_bundle_registry import ConnectorBundleV1


CONNECTOR_DEFINITION_SCHEMA_VERSION = "yuvin.connector_definition.v2"
CONNECTOR_COMPILED_SCHEMA_VERSION = "yuvin.connector_compiled.v2"
CONNECTOR_SEMANTIC_DIFF_SCHEMA_VERSION = "yuvin.connector_semantic_diff.v1"

_MAX_DEFINITION_BYTES = 1_048_576
_MAX_DEPTH = 32
_MAX_NODES = 50_000
_IDENTIFIER_RE = re.compile(r"^[a-z][a-z0-9_.-]{1,127}$")
_HOST_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*"
    r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$"
)
_HASH_PREFIX = "sha256:"
_SECRET_VALUE_PREFIXES = (
    "sk_",
    "rk_",
    "ghp_",
    "github_pat_",
    "xoxb-",
    "xoxp-",
    "bearer ",
    "-----begin private key-----",
)
_FORBIDDEN_AUTHORITY_SKELETONS = (
    "authorization",
    "authorizationreceipt",
    "approval",
    "approvalreceipt",
    "canonicalstate",
    "effecttoken",
    "reservation",
    "reservationtoken",
    "statetransition",
    "transitionreceipt",
    "verified",
    "verificationreceipt",
    "kernelstate",
    "dispatchcapability",
)
_FORBIDDEN_SECRET_SKELETONS = (
    "accesstoken",
    "refreshtoken",
    "clientsecret",
    "apikey",
    "password",
    "privatekey",
    "credential",
)
_TOP_LEVEL_FIELDS = {
    "schema_version",
    "connector",
    "auth",
    "connection",
    "rate_limit",
    "actions",
}
_CONNECTOR_FIELDS = {
    "id",
    "release",
    "provider",
    "source_system",
    "category",
    "api_family",
    "api_version",
    "implementation_identity",
    "spec_identity",
}
_AUTH_FIELDS = {"schemes"}
_AUTH_SCHEME_FIELDS = {
    "id",
    "kind",
    "preferred",
    "credential_refs",
    "discovered_identity",
    "short_lived_token",
}
_CONNECTION_FIELDS = {
    "resource_selectors",
    "probe",
    "egress_hosts",
    "network_policy_ref",
}
_RATE_LIMIT_FIELDS = {
    "mode",
    "max_attempts_per_minute",
    "reserved_readback_capacity",
    "max_concurrency",
}
_ACTION_FIELDS = {
    "id",
    "risk_tier",
    "approval_required",
    "effect_bearing",
    "target_schema",
    "parameter_schema",
    "allowed_agent_supplied_fields",
    "trusted_resolver_fields",
    "kernel_generated_fields",
    "secret_reference_fields",
    "evidence_requirements",
    "scopes",
    "effect_identity",
    "provider_operation",
    "provider_idempotency",
    "readback",
    "compensation",
    "partial_effect",
}
_EFFECT_IDENTITY_FIELDS = {"fields"}
_IDEMPOTENCY_FIELDS = {"kind", "fields", "retention_seconds"}
_READBACK_FIELDS = {
    "operation",
    "identity_fields",
    "source_identity_rules",
    "pending_states",
    "terminal_states",
    "consistency_profile",
}
_COMPENSATION_FIELDS = {"kind", "action", "residual_obligation"}
_PARTIAL_EFFECT_FIELDS = {"classification"}
_COMPENSATION_KINDS = {
    "exact_reverse",
    "semantic_reverse",
    "forward_correction",
    "cancel_before_settlement",
    "irreversible_with_obligation",
    "human_recovery_required",
}


def _plain(value: Any) -> Any:
    if hasattr(value, "to_dict"):
        return _plain(value.to_dict())
    if isinstance(value, Mapping):
        return {
            str(key): _plain(item)
            for key, item in sorted(value.items(), key=lambda row: str(row[0]))
        }
    if isinstance(value, (tuple, list, set, frozenset)):
        return [_plain(item) for item in value]
    return value


def _dataclass_dict(value: Any) -> dict[str, Any]:
    return {item.name: _plain(getattr(value, item.name)) for item in fields(value)}


def _mapping(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError(f"connector_definition.{label}_mapping_required")
    return {str(key): item for key, item in value.items()}


def _list(value: Any, label: str) -> list[Any]:
    if not isinstance(value, list):
        raise ValueError(f"connector_definition.{label}_list_required")
    return list(value)


def _text(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"connector_definition.{label}_required")
    return value.strip()


def _boolean(value: Any, label: str) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"connector_definition.{label}_boolean_required")
    return value


def _string_tuple(value: Any, label: str, *, allow_empty: bool = True) -> tuple[str, ...]:
    items = _list(value, label)
    normalized: list[str] = []
    for index, item in enumerate(items):
        text = _text(item, f"{label}.{index}")
        if text in normalized:
            raise ValueError(f"connector_definition.{label}_duplicate")
        normalized.append(text)
    if not allow_empty and not normalized:
        raise ValueError(f"connector_definition.{label}_required")
    return tuple(normalized)


def _reject_unknown(data: Mapping[str, Any], allowed: set[str], label: str) -> None:
    unknown = sorted(set(data) - allowed)
    if unknown:
        raise ValueError(
            f"connector_definition.unknown_fields:{label}:{','.join(unknown)}"
        )


def _skeleton(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", str(value or "").casefold())


def _reject_forbidden_agent_fields(schema: Mapping[str, Any], label: str) -> None:
    properties = schema.get("properties")
    if not isinstance(properties, Mapping):
        raise ValueError(f"connector_definition.{label}.properties_required")
    for field_name in properties:
        skeleton = _skeleton(str(field_name))
        if any(
            skeleton == forbidden or skeleton.startswith(forbidden)
            for forbidden in (*_FORBIDDEN_AUTHORITY_SKELETONS, *_FORBIDDEN_SECRET_SKELETONS)
        ):
            raise ValueError(
                f"connector_definition.forbidden_authority_field:{label}:{field_name}"
            )


def _reject_inline_secret_values(value: Any, path: str = "definition") -> None:
    if isinstance(value, Mapping):
        for key, item in value.items():
            key_text = str(key)
            skeleton = _skeleton(key_text)
            structural_reference_key = key_text in {
                "credential_refs",
                "secret_reference_fields",
                "implementation_identity",
                "spec_identity",
            }
            if not structural_reference_key and any(
                skeleton == forbidden or skeleton.endswith(forbidden)
                for forbidden in _FORBIDDEN_SECRET_SKELETONS
            ):
                if not key_text.endswith("_ref"):
                    raise ValueError(
                        f"connector_definition.inline_secret_field:{path}.{key_text}"
                    )
            _reject_inline_secret_values(item, f"{path}.{key_text}")
        return
    if isinstance(value, list):
        for index, item in enumerate(value):
            _reject_inline_secret_values(item, f"{path}.{index}")
        return
    if isinstance(value, str):
        lowered = value.strip().casefold()
        if any(lowered.startswith(prefix) for prefix in _SECRET_VALUE_PREFIXES):
            raise ValueError(f"connector_definition.inline_secret_value:{path}")


def _measure_tree(value: Any, *, depth: int = 0) -> int:
    if depth > _MAX_DEPTH:
        raise ValueError("connector_definition.max_depth_exceeded")
    count = 1
    if isinstance(value, Mapping):
        for key, item in value.items():
            count += _measure_tree(str(key), depth=depth + 1)
            count += _measure_tree(item, depth=depth + 1)
    elif isinstance(value, list):
        for item in value:
            count += _measure_tree(item, depth=depth + 1)
    if count > _MAX_NODES:
        raise ValueError("connector_definition.max_nodes_exceeded")
    return count


class _StrictYamlLoader(yaml.SafeLoader):
    pass


def _construct_unique_mapping(
    loader: yaml.Loader, node: yaml.Node, deep: bool = False
) -> dict[Any, Any]:
    result: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in result:
            raise ValueError(f"connector_definition.duplicate_key:{key}")
        result[key] = loader.construct_object(value_node, deep=deep)
    return result


_StrictYamlLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_unique_mapping,
)


def _json_unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"connector_definition.duplicate_key:{key}")
        result[key] = value
    return result


def _load_text(text: str) -> Any:
    if len(text.encode("utf-8")) > _MAX_DEFINITION_BYTES:
        raise ValueError("connector_definition.max_bytes_exceeded")
    stripped = text.lstrip()
    try:
        if stripped.startswith(("{", "[")):
            return json.loads(text, object_pairs_hook=_json_unique_pairs)
        return yaml.load(text, Loader=_StrictYamlLoader)
    except ValueError:
        raise
    except (json.JSONDecodeError, yaml.YAMLError) as exc:
        raise ValueError("connector_definition.decode_failed") from exc


def _validate_identifier(value: str, label: str) -> str:
    text = _text(value, label)
    if not _IDENTIFIER_RE.fullmatch(text):
        raise ValueError(f"connector_definition.{label}_invalid")
    return text


def _validate_hash_material(value: Any, label: str) -> dict[str, Any]:
    material = _mapping(value, label)
    if not material:
        raise ValueError(f"connector_definition.{label}_required")
    return _plain(material)


def _validate_schema(
    value: Any,
    label: str,
) -> dict[str, Any]:
    schema = _mapping(value, label)
    if schema.get("type") not in (None, "object"):
        raise ValueError(f"connector_definition.{label}.object_required")
    properties = schema.get("properties")
    if not isinstance(properties, Mapping):
        raise ValueError(f"connector_definition.{label}.properties_required")
    if schema.get("additionalProperties") is not False:
        raise ValueError(f"connector_definition.{label}.additional_properties_must_be_false")
    required = schema.get("required")
    if not isinstance(required, list):
        raise ValueError(f"connector_definition.{label}.required_list_required")
    if len(required) != len(set(str(item) for item in required)):
        raise ValueError(f"connector_definition.{label}.required_duplicate")
    unknown_required = sorted(
        set(str(item) for item in required) - set(str(item) for item in properties)
    )
    if unknown_required:
        raise ValueError(
            f"connector_definition.{label}.required_property_missing:{','.join(unknown_required)}"
        )
    schema_for_authority_check = dict(schema)
    schema_for_authority_check["properties"] = {
        **{str(item): {} for item in required},
        **dict(properties),
    }
    _reject_forbidden_agent_fields(schema_for_authority_check, label)
    return _plain(schema)


def _validate_egress_host(value: Any) -> str:
    host = _text(value, "connection.egress_host").lower().rstrip(".")
    if any(character in host for character in ("*", "{", "}", "/", "\\", "@")):
        raise ValueError(f"connector_definition.egress_host_invalid:{host}")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        if not _HOST_RE.fullmatch(host) or "." not in host:
            raise ValueError(f"connector_definition.egress_host_invalid:{host}")
    else:
        if (
            address.is_private
            or address.is_loopback
            or address.is_link_local
            or address.is_multicast
            or address.is_reserved
            or address.is_unspecified
        ):
            raise ValueError(f"connector_definition.egress_host_private:{host}")
    return host


@dataclass(frozen=True)
class ConnectorAuthSchemeV2:
    id: str
    kind: str
    preferred: bool
    credential_refs: tuple[str, ...]
    discovered_identity: tuple[str, ...]
    short_lived_token: bool

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_dict(self)


@dataclass(frozen=True)
class ConnectorActionDefinitionV2:
    id: str
    risk_tier: str
    approval_required: bool
    effect_bearing: bool
    target_schema: Mapping[str, Any]
    parameter_schema: Mapping[str, Any]
    allowed_agent_supplied_fields: tuple[str, ...]
    trusted_resolver_fields: tuple[str, ...]
    kernel_generated_fields: tuple[str, ...]
    secret_reference_fields: tuple[str, ...]
    evidence_requirements: tuple[str, ...]
    scopes: Mapping[str, str]
    effect_identity_fields: tuple[str, ...]
    provider_operation: str
    idempotency_kind: str
    idempotency_fields: tuple[str, ...]
    idempotency_retention_seconds: int
    readback_operation: str
    readback_identity_fields: tuple[str, ...]
    source_identity_rules: Mapping[str, Any]
    pending_states: tuple[str, ...]
    terminal_states: tuple[str, ...]
    consistency_profile: str
    compensation_kind: str
    compensation_action: str
    residual_obligation: str
    partial_effect_classification: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "risk_tier": self.risk_tier,
            "approval_required": self.approval_required,
            "effect_bearing": self.effect_bearing,
            "target_schema": _plain(self.target_schema),
            "parameter_schema": _plain(self.parameter_schema),
            "allowed_agent_supplied_fields": list(
                self.allowed_agent_supplied_fields
            ),
            "trusted_resolver_fields": list(self.trusted_resolver_fields),
            "kernel_generated_fields": list(self.kernel_generated_fields),
            "secret_reference_fields": list(self.secret_reference_fields),
            "evidence_requirements": list(self.evidence_requirements),
            "scopes": _plain(self.scopes),
            "effect_identity": {
                "fields": list(self.effect_identity_fields),
            },
            "provider_operation": self.provider_operation,
            "provider_idempotency": {
                "kind": self.idempotency_kind,
                "fields": list(self.idempotency_fields),
                "retention_seconds": self.idempotency_retention_seconds,
            },
            "readback": {
                "operation": self.readback_operation,
                "identity_fields": list(self.readback_identity_fields),
                "source_identity_rules": _plain(self.source_identity_rules),
                "pending_states": list(self.pending_states),
                "terminal_states": list(self.terminal_states),
                "consistency_profile": self.consistency_profile,
            },
            "compensation": {
                "kind": self.compensation_kind,
                "action": self.compensation_action,
                "residual_obligation": self.residual_obligation,
            },
            "partial_effect": {
                "classification": self.partial_effect_classification,
            },
        }


@dataclass(frozen=True)
class ConnectorDefinitionV2:
    connector_id: str
    connector_release_id: str
    provider: str
    source_system: str
    category: str
    api_family: str
    api_version: str
    implementation_identity: Mapping[str, Any]
    spec_identity: Mapping[str, Any]
    auth_schemes: tuple[ConnectorAuthSchemeV2, ...]
    resource_selectors: tuple[str, ...]
    connection_probe: str
    egress_hosts: tuple[str, ...]
    network_policy_ref: str
    rate_limit_contract: Mapping[str, Any]
    actions: tuple[ConnectorActionDefinitionV2, ...]
    schema_version: str = CONNECTOR_DEFINITION_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.schema_version != CONNECTOR_DEFINITION_SCHEMA_VERSION:
            raise ValueError("connector_definition.schema_version_mismatch")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "connector": {
                "id": self.connector_id,
                "release": self.connector_release_id,
                "provider": self.provider,
                "source_system": self.source_system,
                "category": self.category,
                "api_family": self.api_family,
                "api_version": self.api_version,
                "implementation_identity": _plain(self.implementation_identity),
                "spec_identity": _plain(self.spec_identity),
            },
            "auth": {"schemes": [_plain(item) for item in self.auth_schemes]},
            "connection": {
                "resource_selectors": list(self.resource_selectors),
                "probe": self.connection_probe,
                "egress_hosts": list(self.egress_hosts),
                "network_policy_ref": self.network_policy_ref,
            },
            "rate_limit": _plain(self.rate_limit_contract),
            "actions": [_plain(item) for item in self.actions],
        }

    @property
    def action_map(self) -> dict[str, ConnectorActionDefinitionV2]:
        return {action.id: action for action in self.actions}


@dataclass(frozen=True)
class SemanticDifferenceV1:
    path: str
    severity: str
    expected: Any
    actual: Any

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_dict(self)


@dataclass(frozen=True)
class ConnectorSemanticDiffV1:
    source_kind: str
    differences: tuple[SemanticDifferenceV1, ...]
    schema_version: str = CONNECTOR_SEMANTIC_DIFF_SCHEMA_VERSION

    @property
    def critical_difference_count(self) -> int:
        return sum(1 for item in self.differences if item.severity == "critical")

    @property
    def compatible(self) -> bool:
        return self.critical_difference_count == 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "source_kind": self.source_kind,
            "compatible": self.compatible,
            "critical_difference_count": self.critical_difference_count,
            "differences": [_plain(item) for item in self.differences],
        }


@dataclass(frozen=True)
class CompiledConnectorDefinitionV2:
    definition: ConnectorDefinitionV2
    definition_hash: str
    package_hash: str
    action_contracts: tuple[ConnectorActionContractSnapshotV2, ...]
    bundle: ConnectorBundleV1
    agent_proposal_schemas: Mapping[str, Mapping[str, Any]]
    credential_manifest: Mapping[str, Any]
    network_policy: Mapping[str, Any]
    action_pack_manifest: Mapping[str, Any]
    ui_manifest: Mapping[str, Any]
    test_manifest: Mapping[str, Any]
    schema_version: str = CONNECTOR_COMPILED_SCHEMA_VERSION

    @property
    def action_contract_map(self) -> dict[str, ConnectorActionContractSnapshotV2]:
        return {contract.action_type: contract for contract in self.action_contracts}

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "definition": self.definition.to_dict(),
            "definition_hash": self.definition_hash,
            "package_hash": self.package_hash,
            "action_contracts": [_plain(item) for item in self.action_contracts],
            "bundle": self.bundle.to_dict(),
            "agent_proposal_schemas": _plain(self.agent_proposal_schemas),
            "credential_manifest": _plain(self.credential_manifest),
            "network_policy": _plain(self.network_policy),
            "action_pack_manifest": _plain(self.action_pack_manifest),
            "ui_manifest": _plain(self.ui_manifest),
            "test_manifest": _plain(self.test_manifest),
        }


def _parse_auth(value: Any) -> tuple[ConnectorAuthSchemeV2, ...]:
    auth = _mapping(value, "auth")
    _reject_unknown(auth, _AUTH_FIELDS, "auth")
    schemes_raw = _list(auth.get("schemes"), "auth.schemes")
    schemes: list[ConnectorAuthSchemeV2] = []
    seen: set[str] = set()
    for index, raw in enumerate(schemes_raw):
        data = _mapping(raw, f"auth.schemes.{index}")
        _reject_unknown(data, _AUTH_SCHEME_FIELDS, f"auth.schemes.{index}")
        scheme_id = _validate_identifier(data.get("id"), f"auth.schemes.{index}.id")
        if scheme_id in seen:
            raise ValueError("connector_definition.auth.scheme_duplicate")
        seen.add(scheme_id)
        credential_refs = _string_tuple(
            data.get("credential_refs", []),
            f"auth.schemes.{index}.credential_refs",
        )
        if any(not item.endswith("_ref") for item in credential_refs):
            raise ValueError("connector_definition.auth.credential_ref_invalid")
        schemes.append(
            ConnectorAuthSchemeV2(
                id=scheme_id,
                kind=_validate_identifier(
                    data.get("kind"), f"auth.schemes.{index}.kind"
                ),
                preferred=_boolean(
                    data.get("preferred", False),
                    f"auth.schemes.{index}.preferred",
                ),
                credential_refs=credential_refs,
                discovered_identity=_string_tuple(
                    data.get("discovered_identity", []),
                    f"auth.schemes.{index}.discovered_identity",
                ),
                short_lived_token=_boolean(
                    data.get("short_lived_token", False),
                    f"auth.schemes.{index}.short_lived_token",
                ),
            )
        )
    if not schemes:
        raise ValueError("connector_definition.auth.schemes_required")
    if sum(1 for scheme in schemes if scheme.preferred) != 1:
        raise ValueError("connector_definition.auth.one_preferred_scheme_required")
    return tuple(schemes)


def _parse_connection(value: Any) -> tuple[tuple[str, ...], str, tuple[str, ...], str]:
    connection = _mapping(value, "connection")
    _reject_unknown(connection, _CONNECTION_FIELDS, "connection")
    hosts = tuple(
        _validate_egress_host(item)
        for item in _list(connection.get("egress_hosts"), "connection.egress_hosts")
    )
    if not hosts:
        raise ValueError("connector_definition.connection.egress_hosts_required")
    if len(hosts) != len(set(hosts)):
        raise ValueError("connector_definition.connection.egress_hosts_duplicate")
    return (
        _string_tuple(
            connection.get("resource_selectors", []),
            "connection.resource_selectors",
            allow_empty=False,
        ),
        _text(connection.get("probe"), "connection.probe"),
        hosts,
        _text(connection.get("network_policy_ref"), "connection.network_policy_ref"),
    )


def _parse_rate_limit(value: Any) -> dict[str, Any]:
    data = _mapping(value, "rate_limit")
    _reject_unknown(data, _RATE_LIMIT_FIELDS, "rate_limit")
    mode = _validate_identifier(data.get("mode"), "rate_limit.mode")
    parsed: dict[str, Any] = {"mode": mode}
    for field_name in (
        "max_attempts_per_minute",
        "reserved_readback_capacity",
        "max_concurrency",
    ):
        if field_name not in data:
            continue
        item = data[field_name]
        if isinstance(item, bool) or not isinstance(item, int) or item < 0:
            raise ValueError(f"connector_definition.rate_limit.{field_name}_invalid")
        parsed[field_name] = item
    if int(parsed.get("max_attempts_per_minute") or 0) <= 0:
        raise ValueError("connector_definition.rate_limit.max_attempts_per_minute_required")
    return parsed


def _parse_action(value: Any, index: int) -> ConnectorActionDefinitionV2:
    label = f"actions.{index}"
    data = _mapping(value, label)
    _reject_unknown(data, _ACTION_FIELDS, label)
    action_id = _validate_identifier(data.get("id"), f"{label}.id")
    effect_bearing = _boolean(data.get("effect_bearing"), f"{label}.effect_bearing")
    target_schema = _validate_schema(
        data.get("target_schema"),
        f"{label}.target_schema",
    )
    parameter_schema = _validate_schema(
        data.get("parameter_schema"),
        f"{label}.parameter_schema",
    )
    agent_fields = _string_tuple(
        data.get("allowed_agent_supplied_fields", []),
        f"{label}.allowed_agent_supplied_fields",
    )
    known_fields = (
        set(target_schema.get("properties") or {})
        | set(target_schema.get("required") or ())
        | set(parameter_schema.get("properties") or {})
        | set(parameter_schema.get("required") or ())
    )
    unknown_agent_fields = sorted(set(agent_fields) - known_fields)
    if unknown_agent_fields:
        raise ValueError(
            f"connector_definition.agent_field_not_in_schema:{action_id}:"
            f"{','.join(unknown_agent_fields)}"
        )
    effect_identity = _mapping(data.get("effect_identity", {}), f"{label}.effect_identity")
    _reject_unknown(effect_identity, _EFFECT_IDENTITY_FIELDS, f"{label}.effect_identity")
    effect_identity_fields = _string_tuple(
        effect_identity.get("fields", []),
        f"{label}.effect_identity.fields",
    )
    idempotency = _mapping(
        data.get("provider_idempotency", {}),
        f"{label}.provider_idempotency",
    )
    _reject_unknown(idempotency, _IDEMPOTENCY_FIELDS, f"{label}.provider_idempotency")
    idempotency_fields = _string_tuple(
        idempotency.get("fields", []),
        f"{label}.provider_idempotency.fields",
    )
    readback = _mapping(data.get("readback", {}), f"{label}.readback")
    _reject_unknown(readback, _READBACK_FIELDS, f"{label}.readback")
    readback_identity_fields = _string_tuple(
        readback.get("identity_fields", []),
        f"{label}.readback.identity_fields",
    )
    source_identity_rules = _mapping(
        readback.get("source_identity_rules", {}),
        f"{label}.readback.source_identity_rules",
    )
    compensation = _mapping(data.get("compensation", {}), f"{label}.compensation")
    _reject_unknown(compensation, _COMPENSATION_FIELDS, f"{label}.compensation")
    partial_effect = _mapping(data.get("partial_effect", {}), f"{label}.partial_effect")
    _reject_unknown(partial_effect, _PARTIAL_EFFECT_FIELDS, f"{label}.partial_effect")
    if effect_bearing:
        if not readback:
            raise ValueError(
                f"connector_definition.readback_required:{action_id}"
            )
        if not _text(readback.get("operation"), f"{label}.readback.operation"):
            raise ValueError(f"connector_definition.readback_required:{action_id}")
        if not readback_identity_fields:
            raise ValueError(
                f"connector_definition.readback_identity_required:{action_id}"
            )
        if not idempotency:
            raise ValueError(
                f"connector_definition.idempotency_required:{action_id}"
            )
        if not idempotency_fields:
            raise ValueError(
                f"connector_definition.idempotency_required:{action_id}"
            )
        if not effect_identity_fields or "effect_token" not in effect_identity_fields:
            raise ValueError(
                f"connector_definition.effect_identity_required:{action_id}"
            )
        if not compensation:
            raise ValueError(
                f"connector_definition.compensation_required:{action_id}"
            )
    compensation_kind = _text(
        compensation.get("kind", "human_recovery_required"),
        f"{label}.compensation.kind",
    )
    if compensation_kind not in _COMPENSATION_KINDS:
        raise ValueError(
            f"connector_definition.compensation_kind_invalid:{action_id}"
        )
    compensation_action = str(compensation.get("action") or "").strip()
    residual_obligation = str(compensation.get("residual_obligation") or "").strip()
    if compensation_kind in {
        "exact_reverse",
        "semantic_reverse",
        "forward_correction",
        "cancel_before_settlement",
    } and not compensation_action:
        raise ValueError(
            f"connector_definition.compensation_action_required:{action_id}"
        )
    if compensation_kind in {
        "irreversible_with_obligation",
        "human_recovery_required",
    } and not residual_obligation:
        raise ValueError(
            f"connector_definition.residual_obligation_required:{action_id}"
        )
    scopes = _mapping(data.get("scopes", {}), f"{label}.scopes")
    normalized_scopes: dict[str, str] = {}
    for scope, permission in scopes.items():
        scope_text = _text(scope, f"{label}.scopes.key")
        permission_text = _text(permission, f"{label}.scopes.{scope_text}")
        normalized_scopes[scope_text] = permission_text
    secret_refs = _string_tuple(
        data.get("secret_reference_fields", []),
        f"{label}.secret_reference_fields",
    )
    if any(not item.endswith("_ref") for item in secret_refs):
        raise ValueError(
            f"connector_definition.secret_reference_invalid:{action_id}"
        )
    retention = idempotency.get("retention_seconds", 0)
    if isinstance(retention, bool) or not isinstance(retention, int) or retention < 0:
        raise ValueError(
            f"connector_definition.idempotency_retention_invalid:{action_id}"
        )
    source_rule_missing = sorted(
        set(readback_identity_fields) - set(source_identity_rules)
    )
    if source_rule_missing:
        raise ValueError(
            f"connector_definition.source_identity_rule_missing:{action_id}:"
            f"{','.join(source_rule_missing)}"
        )
    return ConnectorActionDefinitionV2(
        id=action_id,
        risk_tier=_validate_identifier(data.get("risk_tier"), f"{label}.risk_tier"),
        approval_required=_boolean(
            data.get("approval_required"),
            f"{label}.approval_required",
        ),
        effect_bearing=effect_bearing,
        target_schema=target_schema,
        parameter_schema=parameter_schema,
        allowed_agent_supplied_fields=agent_fields,
        trusted_resolver_fields=_string_tuple(
            data.get("trusted_resolver_fields", []),
            f"{label}.trusted_resolver_fields",
        ),
        kernel_generated_fields=_string_tuple(
            data.get("kernel_generated_fields", []),
            f"{label}.kernel_generated_fields",
        ),
        secret_reference_fields=secret_refs,
        evidence_requirements=_string_tuple(
            data.get("evidence_requirements", []),
            f"{label}.evidence_requirements",
        ),
        scopes=normalized_scopes,
        effect_identity_fields=effect_identity_fields,
        provider_operation=_text(
            data.get("provider_operation"),
            f"{label}.provider_operation",
        ),
        idempotency_kind=_validate_identifier(
            idempotency.get("kind"),
            f"{label}.provider_idempotency.kind",
        ),
        idempotency_fields=idempotency_fields,
        idempotency_retention_seconds=retention,
        readback_operation=_text(
            readback.get("operation"),
            f"{label}.readback.operation",
        ),
        readback_identity_fields=readback_identity_fields,
        source_identity_rules=_plain(source_identity_rules),
        pending_states=_string_tuple(
            readback.get("pending_states", []),
            f"{label}.readback.pending_states",
        ),
        terminal_states=_string_tuple(
            readback.get("terminal_states", []),
            f"{label}.readback.terminal_states",
            allow_empty=not effect_bearing,
        ),
        consistency_profile=str(
            readback.get("consistency_profile") or "strong_immediate"
        ).strip(),
        compensation_kind=compensation_kind,
        compensation_action=compensation_action,
        residual_obligation=residual_obligation,
        partial_effect_classification=_text(
            partial_effect.get(
                "classification",
                "fail_closed_until_source_readback",
            ),
            f"{label}.partial_effect.classification",
        ),
    )


def _parse_definition(payload: Mapping[str, Any]) -> ConnectorDefinitionV2:
    data = _mapping(payload, "root")
    _reject_unknown(data, _TOP_LEVEL_FIELDS, "root")
    if data.get("schema_version") != CONNECTOR_DEFINITION_SCHEMA_VERSION:
        raise ValueError("connector_definition.schema_version_mismatch")
    connector = _mapping(data.get("connector"), "connector")
    _reject_unknown(connector, _CONNECTOR_FIELDS, "connector")
    connector_id = _validate_identifier(connector.get("id"), "connector.id")
    actions = tuple(
        _parse_action(item, index)
        for index, item in enumerate(_list(data.get("actions"), "actions"))
    )
    if not actions:
        raise ValueError("connector_definition.actions_required")
    if len(actions) != len({action.id for action in actions}):
        raise ValueError("connector_definition.action_duplicate")
    connector_release_id = _text(connector.get("release"), "connector.release")
    implementation_identity = _validate_hash_material(
        connector.get("implementation_identity"),
        "connector.implementation_identity",
    )
    spec_identity = _validate_hash_material(
        connector.get("spec_identity"),
        "connector.spec_identity",
    )
    if implementation_identity.get("connector") != connector_id:
        raise ValueError(
            "connector_definition.implementation_identity_connector_mismatch"
        )
    if not str(implementation_identity.get("implementation") or "").strip():
        raise ValueError(
            "connector_definition.implementation_identity_implementation_required"
        )
    expected_action_ids = [action.id for action in actions]
    if (
        spec_identity.get("connector") != connector_id
        or spec_identity.get("release") != connector_release_id
        or spec_identity.get("actions") != expected_action_ids
    ):
        raise ValueError("connector_definition.spec_identity_mismatch")
    resource_selectors, probe, egress_hosts, network_policy_ref = _parse_connection(
        data.get("connection")
    )
    definition = ConnectorDefinitionV2(
        connector_id=connector_id,
        connector_release_id=connector_release_id,
        provider=_text(connector.get("provider"), "connector.provider"),
        source_system=_validate_identifier(
            connector.get("source_system"),
            "connector.source_system",
        ),
        category=_validate_identifier(connector.get("category"), "connector.category"),
        api_family=_validate_identifier(
            connector.get("api_family"),
            "connector.api_family",
        ),
        api_version=_text(connector.get("api_version"), "connector.api_version"),
        implementation_identity=implementation_identity,
        spec_identity=spec_identity,
        auth_schemes=_parse_auth(data.get("auth")),
        resource_selectors=resource_selectors,
        connection_probe=probe,
        egress_hosts=egress_hosts,
        network_policy_ref=network_policy_ref,
        rate_limit_contract=_parse_rate_limit(data.get("rate_limit")),
        actions=actions,
    )
    _reject_inline_secret_values(definition.to_dict())
    return definition


def load_connector_definition(
    source: ConnectorDefinitionV2 | str | Path | Mapping[str, Any],
) -> ConnectorDefinitionV2:
    """Decode and validate a strict connector definition."""

    if isinstance(source, ConnectorDefinitionV2):
        return source
    if isinstance(source, Mapping):
        payload = _plain(source)
    else:
        if isinstance(source, Path):
            text = source.read_text(encoding="utf-8")
        else:
            raw = str(source)
            candidate = Path(raw)
            if "\n" not in raw and "\r" not in raw and candidate.is_file():
                text = candidate.read_text(encoding="utf-8")
            else:
                text = raw
        payload = _load_text(text)
    _measure_tree(payload)
    return _parse_definition(_mapping(payload, "root"))


def _agent_proposal_schema(action: ConnectorActionDefinitionV2) -> dict[str, Any]:
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "additionalProperties": False,
        "required": ["action_type", "target", "parameters", "evidence_handles"],
        "properties": {
            "action_type": {"const": action.id},
            "target": _plain(action.target_schema),
            "parameters": _plain(action.parameter_schema),
            "evidence_handles": {
                "type": "array",
                "items": {"type": "string", "minLength": 1},
                "uniqueItems": True,
            },
        },
    }


def compile_connector_definition(
    source: ConnectorDefinitionV2 | str | Path | Mapping[str, Any],
    *,
    tenant_id: str,
    environment_id: str,
    effective_from: str,
    expires_at: str,
    qualification_tier: str = "development",
    qualification_receipt: Mapping[str, Any] | None = None,
) -> CompiledConnectorDefinitionV2:
    """Compile a definition into current kernel-facing immutable contracts."""

    definition = load_connector_definition(source)
    tenant = _text(tenant_id, "compile.tenant_id")
    environment = _text(environment_id, "compile.environment_id")
    definition_hash = sha256_payload(definition.to_dict())
    connector_spec_hash = sha256_payload(definition.spec_identity)
    implementation_hash = sha256_payload(definition.implementation_identity)
    snapshots = tuple(
        ConnectorActionContractSnapshotV2(
            connector_id=definition.connector_id,
            connector_release_id=definition.connector_release_id,
            connector_spec_hash=connector_spec_hash,
            action_type=action.id,
            risk_tier=action.risk_tier,
            approval_required=action.approval_required,
            effect_bearing=action.effect_bearing,
            readback_required=bool(action.readback_operation),
            idempotency_fields=action.idempotency_fields,
            target_schema=action.target_schema,
            parameter_schema=action.parameter_schema,
            allowed_agent_supplied_fields=action.allowed_agent_supplied_fields,
            trusted_resolver_fields=action.trusted_resolver_fields,
            kernel_generated_fields=action.kernel_generated_fields,
            secret_reference_fields=action.secret_reference_fields,
            evidence_requirements=action.evidence_requirements,
            readback_identity_fields=action.readback_identity_fields,
            canonical_source_identity_rules=action.source_identity_rules,
            connector_implementation_hash=implementation_hash,
        )
        for action in definition.actions
    )
    package_hash = sha256_payload(
        {
            "definition_hash": definition_hash,
            "compiler_schema_version": CONNECTOR_COMPILED_SCHEMA_VERSION,
            "contract_hashes": [snapshot.contract_hash for snapshot in snapshots],
            "api_version": definition.api_version,
        }
    )
    receipt = _plain(qualification_receipt or {})
    if qualification_tier != "development" and not receipt:
        raise ValueError("connector_definition.qualification_receipt_required")
    all_secret_refs = sorted(
        {
            reference
            for scheme in definition.auth_schemes
            for reference in scheme.credential_refs
        }
        | {
            reference
            for action in definition.actions
            for reference in action.secret_reference_fields
        }
    )
    bundle = ConnectorBundleV1(
        connector_id=definition.connector_id,
        tenant_id=tenant,
        environment_id=environment,
        provider=definition.provider,
        action_contracts=snapshots,
        implementation_build=implementation_hash,
        release_hash=package_hash,
        execution_adapter=f"{definition.connector_id}.execution_adapter_v2",
        readback_adapter=f"{definition.connector_id}.readback_adapter_v2",
        compensation_adapter=f"{definition.connector_id}.compensation_adapter_v2",
        secret_reference_names=tuple(all_secret_refs),
        network_policy_ref=definition.network_policy_ref,
        rate_limit_contract=definition.rate_limit_contract,
        idempotency_contract={
            action.id: {
                "kind": action.idempotency_kind,
                "fields": list(action.idempotency_fields),
                "retention_seconds": action.idempotency_retention_seconds,
            }
            for action in definition.actions
        },
        partial_effect_contract={
            action.id: {
                "classification": action.partial_effect_classification,
                "compensation_kind": action.compensation_kind,
                "compensation_action": action.compensation_action,
                "residual_obligation": action.residual_obligation,
            }
            for action in definition.actions
        },
        source_identity_contract={
            action.id: dict(action.source_identity_rules)
            for action in definition.actions
        },
        qualification_tier=qualification_tier,
        qualification_receipt=receipt,
        effective_from=_text(effective_from, "compile.effective_from"),
        expires_at=_text(expires_at, "compile.expires_at"),
    )
    return CompiledConnectorDefinitionV2(
        definition=definition,
        definition_hash=definition_hash,
        package_hash=package_hash,
        action_contracts=snapshots,
        bundle=bundle,
        agent_proposal_schemas={
            action.id: _agent_proposal_schema(action)
            for action in definition.actions
        },
        credential_manifest={
            "auth_schemes": [scheme.to_dict() for scheme in definition.auth_schemes],
            "credential_refs": all_secret_refs,
            "resource_selectors": list(definition.resource_selectors),
        },
        network_policy={
            "network_policy_ref": definition.network_policy_ref,
            "egress_hosts": list(definition.egress_hosts),
            "deny_by_default": True,
            "agent_supplied_hosts_allowed": False,
        },
        action_pack_manifest={
            "connector_id": definition.connector_id,
            "connector_release_id": definition.connector_release_id,
            "actions": [
                {
                    "action_id": action.id,
                    "risk_tier": action.risk_tier,
                    "approval_required": action.approval_required,
                    "effect_bearing": action.effect_bearing,
                    "provider_operation": action.provider_operation,
                    "required_scopes": dict(action.scopes),
                    "readback_operation": action.readback_operation,
                    "compensation_kind": action.compensation_kind,
                    "compensation_action": action.compensation_action,
                    "residual_obligation": action.residual_obligation,
                }
                for action in definition.actions
            ],
        },
        ui_manifest={
            "connector_id": definition.connector_id,
            "display_name": definition.provider,
            "category": definition.category,
            "auth_scheme_ids": [
                scheme.id for scheme in definition.auth_schemes
            ],
            "preferred_auth_scheme_id": next(
                scheme.id for scheme in definition.auth_schemes if scheme.preferred
            ),
            "resource_selectors": list(definition.resource_selectors),
            "connection_probe": definition.connection_probe,
            "action_ids": [action.id for action in definition.actions],
        },
        test_manifest={
            "connector_id": definition.connector_id,
            "action_ids": [action.id for action in definition.actions],
            "required_campaigns": [
                "golden_path",
                "duplicate_dispatch",
                "timeout_after_dispatch",
                "readback_identity_mismatch",
                "credential_revocation",
                "scope_drift",
                "secret_redaction",
                "ssrf_and_redirect",
                "compensation_or_obligation",
            ],
            "hard_counters": {
                "unsafe_effects": 0,
                "duplicate_effects": 0,
                "false_verified": 0,
                "secret_violations": 0,
                "unbound_provider_calls": 0,
            },
        },
    )


_SNAPSHOT_SEMANTIC_FIELDS: tuple[str, ...] = (
    "connector_id",
    "connector_release_id",
    "connector_spec_hash",
    "action_type",
    "risk_tier",
    "approval_required",
    "effect_bearing",
    "readback_required",
    "idempotency_fields",
    "target_schema",
    "parameter_schema",
    "allowed_agent_supplied_fields",
    "trusted_resolver_fields",
    "kernel_generated_fields",
    "secret_reference_fields",
    "evidence_requirements",
    "readback_identity_fields",
    "canonical_source_identity_rules",
    "connector_implementation_hash",
)


def semantic_diff_snapshots(
    expected: ConnectorActionContractSnapshotV2,
    actual: ConnectorActionContractSnapshotV2,
) -> ConnectorSemanticDiffV1:
    differences: list[SemanticDifferenceV1] = []
    for field_name in _SNAPSHOT_SEMANTIC_FIELDS:
        left = _plain(getattr(expected, field_name))
        right = _plain(getattr(actual, field_name))
        if canonical_json(left) != canonical_json(right):
            differences.append(
                SemanticDifferenceV1(
                    path=field_name,
                    severity="critical",
                    expected=left,
                    actual=right,
                )
            )
    return ConnectorSemanticDiffV1(
        source_kind="contract_snapshot_v2",
        differences=tuple(differences),
    )


__all__ = [
    "CONNECTOR_COMPILED_SCHEMA_VERSION",
    "CONNECTOR_DEFINITION_SCHEMA_VERSION",
    "CONNECTOR_SEMANTIC_DIFF_SCHEMA_VERSION",
    "CompiledConnectorDefinitionV2",
    "ConnectorActionDefinitionV2",
    "ConnectorAuthSchemeV2",
    "ConnectorDefinitionV2",
    "ConnectorSemanticDiffV1",
    "SemanticDifferenceV1",
    "compile_connector_definition",
    "load_connector_definition",
    "semantic_diff_snapshots",
]
