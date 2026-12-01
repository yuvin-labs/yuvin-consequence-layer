"""Immutable Consequence Layer product application settings."""
from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from yuvin.kernel.action_writer_policy import (
    ProductActionWriterPolicy,
    reject_bare_product_writer_mode,
    resolve_product_action_writer_policy,
)
from yuvin.operator.action_service import resolve_action_reader_policy
from yuvin.installation_profile import ProfileSelectionDecision
from yuvin.profile_selection import select_installation_profile
from yuvin.profiles import resolve_sole_profile
from yuvin.route_packs import route_pack_ids_for_profile
from yuvin.state_migration import YuvinLegacyStateMigrationRequired
from yuvin.tenant_configuration import resolve_yuvin_tenant


APP_SETTINGS_SCHEMA_VERSION = "yuvin.app_settings.v1"
PRODUCT_SURFACE_MODES = frozenset({"canonical"})
AUTH_MODES = frozenset({"local_token", "trusted_proxy", "oidc_jwks", "test"})
STORAGE_BACKENDS = frozenset({"sqlite", "postgresql"})
_POSTGRES_SCHEMA = re.compile(r"^[a-z][a-z0-9_]{0,62}$")
_QUALIFICATION_ENVIRONMENT = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")
_QUALIFICATION_KEY_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")
_QUALIFICATION_SECRET_REFERENCE = re.compile(
    r"^(?:env|secret|vault|kms)://[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$"
)
_GIT_COMMIT = re.compile(r"^[0-9a-f]{40}$")
_SHA256 = re.compile(r"^sha256:[0-9a-f]{64}$")
DEFAULT_CONSOLE_ASSET_ROOT = Path(__file__).resolve().parent / "operator" / "static" / "console"


@dataclass(frozen=True)
class YuvinAppSettings:
    profile_id: str
    reader_mode: str
    surface_mode: str
    host: str
    port: int
    state_root: Path
    action_db_path: Path
    storage_backend: str
    postgres_dsn: str
    postgres_schema: str
    auth_mode: str
    dev_api_docs_enabled: bool
    console_asset_root: Path
    enabled_route_pack_ids: tuple[str, ...]
    tenant_id: str = "default"
    action_writer_policy: ProductActionWriterPolicy | None = None
    profile_decision: ProfileSelectionDecision | None = None
    qualification_environment_id: str = "development"
    qualification_evidence_tenant_id: str = ""
    qualification_evidence_action_id: str = ""
    qualification_tested_source_commit: str = ""
    qualification_tested_package_hash: str = ""
    qualification_signer_root_refs: tuple[tuple[str, str], ...] = ()
    qualification_executor_root_refs: tuple[tuple[str, str], ...] = ()
    qualification_validator_root_refs: tuple[tuple[str, str], ...] = ()
    decision_model_path: Path | None = None
    schema_version: str = APP_SETTINGS_SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "profile_id", resolve_sole_profile(self.profile_id))
        object.__setattr__(self, "reader_mode", _text(self.reader_mode).lower() or "required")
        object.__setattr__(self, "surface_mode", _text(self.surface_mode).lower() or "canonical")
        object.__setattr__(self, "host", _text(self.host) or "127.0.0.1")
        object.__setattr__(self, "port", int(self.port))
        object.__setattr__(self, "state_root", Path(self.state_root).expanduser())
        object.__setattr__(self, "action_db_path", Path(self.action_db_path).expanduser())
        object.__setattr__(
            self,
            "storage_backend",
            _text(self.storage_backend).lower() or "sqlite",
        )
        object.__setattr__(self, "postgres_dsn", _text(self.postgres_dsn))
        object.__setattr__(
            self,
            "postgres_schema",
            _text(self.postgres_schema).lower() or "yuvin",
        )
        object.__setattr__(self, "auth_mode", _text(self.auth_mode).lower() or "local_token")
        object.__setattr__(self, "tenant_id", _text(self.tenant_id) or "default")
        object.__setattr__(self, "console_asset_root", Path(self.console_asset_root).expanduser())
        if self.decision_model_path is not None:
            object.__setattr__(self, "decision_model_path", Path(self.decision_model_path).expanduser())
        if self.action_writer_policy is None:
            object.__setattr__(
                self,
                "action_writer_policy",
                resolve_product_action_writer_policy(
                    profile_id=self.profile_id,
                    surface_mode=self.surface_mode,
                    state_root=self.state_root,
                    action_db_path=self.action_db_path,
                ),
            )
        object.__setattr__(
            self,
            "enabled_route_pack_ids",
            tuple(_text(value) for value in self.enabled_route_pack_ids or () if _text(value)),
        )
        object.__setattr__(
            self,
            "qualification_environment_id",
            _text(self.qualification_environment_id).lower() or "development",
        )
        object.__setattr__(
            self,
            "qualification_evidence_tenant_id",
            _text(self.qualification_evidence_tenant_id),
        )
        object.__setattr__(
            self,
            "qualification_evidence_action_id",
            _text(self.qualification_evidence_action_id),
        )
        object.__setattr__(
            self,
            "qualification_tested_source_commit",
            _text(self.qualification_tested_source_commit).lower(),
        )
        object.__setattr__(
            self,
            "qualification_tested_package_hash",
            _text(self.qualification_tested_package_hash).lower(),
        )
        for field_name in (
            "qualification_signer_root_refs",
            "qualification_executor_root_refs",
            "qualification_validator_root_refs",
        ):
            object.__setattr__(
                self,
                field_name,
                _qualification_root_refs(getattr(self, field_name), field_name),
            )
        if self.surface_mode not in PRODUCT_SURFACE_MODES:
            raise ValueError(f"unknown product surface mode: {self.surface_mode}")
        if self.auth_mode not in AUTH_MODES:
            raise ValueError(f"unknown Consequence Layer auth mode: {self.auth_mode}")
        if self.storage_backend not in STORAGE_BACKENDS:
            raise ValueError(f"unknown Consequence Layer storage backend: {self.storage_backend}")
        if not _POSTGRES_SCHEMA.fullmatch(self.postgres_schema):
            raise ValueError("invalid Consequence Layer PostgreSQL schema")
        if self.storage_backend == "postgresql" and not self.postgres_dsn:
            raise ValueError("Consequence Layer PostgreSQL DSN is required")
        resolve_action_reader_policy(self.reader_mode)
        resolve_sole_profile(self.profile_id)
        if not 1 <= self.port <= 65535:
            raise ValueError(f"invalid Consequence Layer port: {self.port}")
        if self.auth_mode == "local_token" and not _is_loopback_host(self.host):
            raise ValueError("local-token auth is loopback-only unless a production identity provider is configured")
        if not _QUALIFICATION_ENVIRONMENT.fullmatch(
            self.qualification_environment_id
        ):
            raise ValueError(
                "connector_qualification.environment_id_invalid"
            )
        if (
            self.qualification_tested_source_commit
            and not _GIT_COMMIT.fullmatch(
                self.qualification_tested_source_commit
            )
        ):
            raise ValueError(
                "connector_qualification.tested_source_commit_invalid"
            )
        if (
            self.qualification_tested_package_hash
            and not _SHA256.fullmatch(
                self.qualification_tested_package_hash
            )
        ):
            raise ValueError(
                "connector_qualification.tested_package_hash_invalid"
            )
        role_root_sets = (
            self.qualification_signer_root_refs,
            self.qualification_executor_root_refs,
            self.qualification_validator_root_refs,
        )
        root_ids = [
            key_id for roots in role_root_sets for key_id, _ref in roots
        ]
        secret_refs = [
            ref for roots in role_root_sets for _key_id, ref in roots
        ]
        if len(root_ids) != len(set(root_ids)) or len(secret_refs) != len(
            set(secret_refs)
        ):
            raise ValueError(
                "connector_qualification.trust_root_role_separation_required"
            )

    @classmethod
    def resolve(
        cls,
        overrides: Mapping[str, Any] | None = None,
        *,
        environ: Mapping[str, str] | None = None,
    ) -> "YuvinAppSettings":
        env = os.environ if environ is None else environ
        override = dict(overrides or {})
        reject_bare_product_writer_mode(override)
        reader = resolve_action_reader_policy(
            _setting("reader_mode", override, env, "YUVIN_ACTION_READER_MODE") or None,
            env=env,
        )
        surface_mode = (
            _setting("surface_mode", override, env, "YUVIN_PRODUCT_SURFACE_MODE")
            or "canonical"
        ).lower()
        if surface_mode not in PRODUCT_SURFACE_MODES:
            raise ValueError(f"unknown product surface mode: {surface_mode}")
        host = _setting("host", override, env, "YUVIN_HOST") or "127.0.0.1"
        port = int(_setting("port", override, env, "YUVIN_PORT") or 8765)
        state_root = Path(_setting("state_root", override, env, "YUVIN_STATE_DIR") or ".yuvin").expanduser()
        action_db_path = Path(
            _setting("action_db_path", override, env, "YUVIN_ACTION_STATE_DB") or state_root / "action_state.sqlite3"
        ).expanduser()
        storage_backend = (
            _setting("storage_backend", override, env, "YUVIN_STORAGE_BACKEND")
            or "sqlite"
        ).lower()
        postgres_dsn = _setting(
            "postgres_dsn",
            override,
            env,
            "YUVIN_POSTGRES_DSN",
        )
        postgres_schema = (
            _setting(
                "postgres_schema",
                override,
                env,
                "YUVIN_POSTGRES_SCHEMA",
            )
            or "yuvin"
        ).lower()
        explicit_profile = _setting(
            "profile_id",
            override,
            env,
            "YUVIN_RUNTIME_PROFILE",
            "YUVIN_PROFILE",
        )
        profile_decision = select_installation_profile(
            state_root=state_root,
            explicit_profile_id=explicit_profile,
            environ=env,
            created_by_release=_setting("created_by_release", override, env, "YUVIN_RELEASE_ID") or "phase7",
        )
        if profile_decision.migration_required:
            raise YuvinLegacyStateMigrationRequired(
                observation_hash=profile_decision.state_root_observation_hash,
                classification=profile_decision.state_root_classification,
            )
        profile_id = resolve_sole_profile(profile_decision.effective_profile_id)
        auth_mode = (_setting("auth_mode", override, env, "YUVIN_AUTH_MODE") or "local_token").lower()
        if auth_mode == "local_token" and not _is_loopback_host(host):
            production_provider = _production_identity_provider(env)
            if not production_provider:
                raise ValueError("local-token auth is loopback-only unless a production identity provider is configured")
            auth_mode = production_provider
        route_pack_ids = _route_pack_ids(
            _setting("enabled_route_pack_ids", override, env, "YUVIN_ROUTE_PACKS"),
            profile_id=profile_id,
            surface_mode=surface_mode,
        )
        console_asset_root = Path(
            _setting("console_asset_root", override, env, "YUVIN_CONSOLE_ASSET_ROOT")
            or DEFAULT_CONSOLE_ASSET_ROOT
        ).expanduser()
        decision_model_value = _setting("decision_model_path", override, env, "YUVIN_DECISION_MODEL_PATH")
        decision_model_path = Path(decision_model_value).expanduser() if decision_model_value else None
        action_writer_policy = resolve_product_action_writer_policy(
            profile_id=profile_id,
            surface_mode=surface_mode,
            state_root=state_root,
            action_db_path=action_db_path,
        )
        qualification_environment_id = (
            _setting(
                "qualification_environment_id",
                override,
                env,
                "YUVIN_ENVIRONMENT",
            )
            or "development"
        )
        tenant = resolve_yuvin_tenant(env)
        return cls(
            profile_id=profile_id,
            reader_mode=reader.mode,
            surface_mode=surface_mode,
            host=host,
            port=port,
            state_root=state_root,
            action_db_path=action_db_path,
            storage_backend=storage_backend,
            postgres_dsn=postgres_dsn,
            postgres_schema=postgres_schema,
            auth_mode=auth_mode,
            dev_api_docs_enabled=_bool(_setting("dev_api_docs_enabled", override, env, "YUVIN_DEV_API_DOCS")),
            console_asset_root=console_asset_root,
            decision_model_path=decision_model_path,
            enabled_route_pack_ids=route_pack_ids,
            tenant_id=tenant.tenant_id,
            action_writer_policy=action_writer_policy,
            profile_decision=profile_decision,
            qualification_environment_id=qualification_environment_id,
            qualification_evidence_tenant_id=_setting(
                "qualification_evidence_tenant_id",
                override,
                env,
                "YUVIN_QUALIFICATION_EVIDENCE_TENANT_ID",
            ),
            qualification_evidence_action_id=_setting(
                "qualification_evidence_action_id",
                override,
                env,
                "YUVIN_QUALIFICATION_EVIDENCE_ACTION_ID",
            ),
            qualification_tested_source_commit=_setting(
                "qualification_tested_source_commit",
                override,
                env,
                "YUVIN_RELEASE_SOURCE_COMMIT",
            ),
            qualification_tested_package_hash=_setting(
                "qualification_tested_package_hash",
                override,
                env,
                "YUVIN_RELEASE_PACKAGE_HASH",
            ),
            qualification_signer_root_refs=_root_ref_setting(
                "qualification_signer_root_refs",
                override,
                env,
                "YUVIN_QUALIFICATION_SIGNER_ROOT_REFS",
            ),
            qualification_executor_root_refs=_root_ref_setting(
                "qualification_executor_root_refs",
                override,
                env,
                "YUVIN_QUALIFICATION_EXECUTOR_ROOT_REFS",
            ),
            qualification_validator_root_refs=_root_ref_setting(
                "qualification_validator_root_refs",
                override,
                env,
                "YUVIN_QUALIFICATION_VALIDATOR_ROOT_REFS",
            ),
        )

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def diagnostic_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "profile_id": self.profile_id,
            "reader_mode": self.reader_mode,
            "surface_mode": self.surface_mode,
            "host": self.host if _is_loopback_host(self.host) else "<redacted-host>",
            "port": self.port,
            "state_root": "<configured>" if str(self.state_root) else "<unset>",
            "action_db_path": "<configured>" if str(self.action_db_path) else "<unset>",
            "storage_backend": self.storage_backend,
            "postgres_dsn": "<configured>" if self.postgres_dsn else "<unset>",
            "postgres_schema": self.postgres_schema,
            "auth_mode": self.auth_mode,
            "tenant_id": self.tenant_id,
            "dev_api_docs_enabled": self.dev_api_docs_enabled,
            "console_asset_root": "<configured>" if str(self.console_asset_root) else "<unset>",
            "decision_model_path": "<configured>" if self.decision_model_path is not None else "<unset>",
            "enabled_route_pack_ids": list(self.enabled_route_pack_ids),
            "action_writer_policy": self.action_writer_policy.to_diagnostics(),
            "profile_selection": self.profile_decision.diagnostic_dict() if self.profile_decision is not None else {},
            "connector_qualification": {
                "environment_id": self.qualification_environment_id,
                "evidence_store_configured": bool(
                    self.qualification_evidence_tenant_id
                    and self.qualification_evidence_action_id
                ),
                "release_context_configured": bool(
                    self.qualification_tested_source_commit
                    and self.qualification_tested_package_hash
                ),
                "signer_root_count": len(
                    self.qualification_signer_root_refs
                ),
                "executor_root_count": len(
                    self.qualification_executor_root_refs
                ),
                "validator_root_count": len(
                    self.qualification_validator_root_refs
                ),
                "root_set_hash": _qualification_root_set_hash(self),
                "secret_references": "<configured>"
                if any(
                    (
                        self.qualification_signer_root_refs,
                        self.qualification_executor_root_refs,
                        self.qualification_validator_root_refs,
                    )
                )
                else "<unset>",
                "secret_values": "<never emitted>",
            },
        }

    def settings_hash(self) -> str:
        return _sha256_json(self.diagnostic_dict())


def _text(value: Any) -> str:
    return str(value or "").strip()


def _setting(field_name: str, overrides: Mapping[str, Any], env: Mapping[str, str], *env_keys: str) -> str:
    if field_name in overrides and overrides[field_name] is not None:
        value = overrides[field_name]
        if isinstance(value, (tuple, list)):
            return ",".join(str(item) for item in value)
        return _text(value)
    for key in env_keys:
        value = _text(env.get(key))
        if value:
            return value
    return ""


def _root_ref_setting(
    field_name: str,
    overrides: Mapping[str, Any],
    env: Mapping[str, str],
    env_key: str,
) -> tuple[tuple[str, str], ...]:
    if field_name in overrides and overrides[field_name] is not None:
        return _qualification_root_refs(
            overrides[field_name],
            field_name,
        )
    return _qualification_root_refs(env.get(env_key) or (), field_name)


def _qualification_root_refs(
    value: Any,
    field_name: str,
) -> tuple[tuple[str, str], ...]:
    def reject_duplicate_keys(
        pairs: list[tuple[str, Any]],
    ) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, item_value in pairs:
            if key in result:
                raise ValueError(
                    "connector_qualification."
                    "trust_root_key_id_duplicate:"
                    + field_name
                )
            result[key] = item_value
        return result

    selected = value
    if isinstance(selected, str):
        text = selected.strip()
        if not text:
            return ()
        try:
            selected = json.loads(
                text,
                object_pairs_hook=reject_duplicate_keys,
            )
        except json.JSONDecodeError as exc:
            raise ValueError(
                "connector_qualification.trust_root_reference_json_invalid:"
                + field_name
            ) from exc
    if isinstance(selected, Mapping):
        pairs = tuple(selected.items())
    elif isinstance(selected, (tuple, list)):
        pairs = tuple(selected)
    elif selected in (None, ()):
        return ()
    else:
        raise ValueError(
            "connector_qualification.trust_root_reference_mapping_required:"
            + field_name
        )
    normalized: list[tuple[str, str]] = []
    for item in pairs:
        if not isinstance(item, (tuple, list)) or len(item) != 2:
            raise ValueError(
                "connector_qualification.trust_root_reference_entry_invalid:"
                + field_name
            )
        key_id = _text(item[0])
        secret_ref = _text(item[1])
        if not _QUALIFICATION_KEY_ID.fullmatch(key_id):
            raise ValueError(
                "connector_qualification.trust_root_key_id_invalid:"
                + field_name
            )
        if not _QUALIFICATION_SECRET_REFERENCE.fullmatch(secret_ref):
            raise ValueError(
                "connector_qualification.secret_reference_invalid:"
                + field_name
            )
        normalized.append((key_id, secret_ref))
    normalized.sort()
    if len({item[0] for item in normalized}) != len(normalized):
        raise ValueError(
            "connector_qualification.trust_root_key_id_duplicate:"
            + field_name
        )
    return tuple(normalized)


def _qualification_root_set_hash(settings: YuvinAppSettings) -> str:
    return _sha256_json(
        {
            role: [
                {
                    "key_id": key_id,
                    "secret_reference_hash": _sha256_json(secret_ref),
                }
                for key_id, secret_ref in roots
            ]
            for role, roots in (
                ("signer", settings.qualification_signer_root_refs),
                ("executor", settings.qualification_executor_root_refs),
                ("validator", settings.qualification_validator_root_refs),
            )
        }
    )


def _bool(value: Any) -> bool:
    return _text(value).lower() in {"1", "true", "yes", "on"}


def _is_loopback_host(host: str) -> bool:
    normalized = _text(host).lower()
    return normalized in {"127.0.0.1", "localhost", "::1", "[::1]"}


def _production_identity_provider(env: Mapping[str, str]) -> str:
    provider = _text(env.get("YUVIN_PRODUCTION_IDENTITY_PROVIDER")).lower().replace("-", "_")
    if not provider:
        return ""
    if provider in {"trusted_proxy", "trustedproxy"}:
        return "trusted_proxy"
    if provider in {"oidc", "oidc_jwks", "oidcjwks", "jwks"}:
        return "oidc_jwks"
    return "trusted_proxy"


def _route_pack_ids(value: str, *, profile_id: str, surface_mode: str) -> tuple[str, ...]:
    known = route_pack_ids_for_profile(profile_id, surface_mode=surface_mode)
    if _text(value):
        route_pack_ids = tuple(part.strip() for part in value.split(",") if part.strip())
        if route_pack_ids != known:
            raise ValueError(
                f"route packs are fixed for profile {profile_id}: {list(known)}"
            )
    return known


def _sha256_json(payload: Any) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


__all__ = [
    "APP_SETTINGS_SCHEMA_VERSION",
    "AUTH_MODES",
    "DEFAULT_CONSOLE_ASSET_ROOT",
    "PRODUCT_SURFACE_MODES",
    "STORAGE_BACKENDS",
    "YuvinAppSettings",
]
