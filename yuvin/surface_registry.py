"""Machine-readable classification of the canonical Yuvin product surface."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, fields
from enum import Enum
from typing import Any, Literal


SURFACE_REGISTRY_SCHEMA_VERSION = "yuvin.product_surface_registry.v1"


class ProductSurfaceClass(str, Enum):
    CANONICAL = "canonical"
    COMPATIBILITY = "compatibility"
    OPTIONAL = "optional"
    RESEARCH = "research"
    ARCHIVED = "archived"


SurfaceKind = Literal["browser", "api", "cli", "extension", "package", "document"]


@dataclass(frozen=True)
class ProductSurfaceDescriptor:
    surface_id: str
    surface_class: ProductSurfaceClass
    kind: SurfaceKind
    path_or_name: str
    owning_pack_id: str
    profile_ids: tuple[str, ...]
    replacement: str = ""
    operator_visible: bool = False
    mutating: bool = False
    removal_allowed: bool = False

    def __post_init__(self) -> None:
        surface_id = str(self.surface_id or "").strip()
        if not surface_id:
            raise ValueError("surface_id is required")
        object.__setattr__(self, "surface_id", surface_id)
        object.__setattr__(
            self,
            "surface_class",
            ProductSurfaceClass(self.surface_class),
        )
        object.__setattr__(
            self,
            "path_or_name",
            str(self.path_or_name or "").strip(),
        )
        object.__setattr__(
            self,
            "owning_pack_id",
            str(self.owning_pack_id or "").strip(),
        )
        object.__setattr__(
            self,
            "profile_ids",
            tuple(
                str(value or "").strip()
                for value in self.profile_ids or ()
                if str(value or "").strip()
            ),
        )
        object.__setattr__(
            self,
            "replacement",
            str(self.replacement or "").strip(),
        )
        if self.surface_class == ProductSurfaceClass.COMPATIBILITY and not self.replacement:
            raise ValueError(
                f"compatibility surface requires a replacement: {surface_id}"
            )
        if self.surface_class == ProductSurfaceClass.ARCHIVED and not self.replacement:
            raise ValueError(
                f"archived surface requires a replacement: {surface_id}"
            )
        if self.removal_allowed and self.surface_class != ProductSurfaceClass.ARCHIVED:
            raise ValueError(
                f"removal_allowed is limited to archived surfaces: {surface_id}"
            )

    def to_dict(self) -> dict[str, Any]:
        payload = {field.name: getattr(self, field.name) for field in fields(self)}
        payload["surface_class"] = self.surface_class.value
        payload["profile_ids"] = list(self.profile_ids)
        return payload


@dataclass(frozen=True)
class RouteInventoryRow:
    method: str
    path: str
    route_name: str
    router_module: str
    surface_id: str
    surface_class: str
    owning_pack_id: str
    required_profile_ids: tuple[str, ...]
    mutating: bool
    operator_visible: bool
    compatibility_replacement: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "method": self.method,
            "path": self.path,
            "route_name": self.route_name,
            "router_module": self.router_module,
            "surface_id": self.surface_id,
            "surface_class": self.surface_class,
            "owning_pack_id": self.owning_pack_id,
            "required_profile_ids": list(self.required_profile_ids),
            "mutating": self.mutating,
            "operator_visible": self.operator_visible,
            "compatibility_replacement": self.compatibility_replacement,
        }


class ProductSurfaceRegistry:
    def __init__(self, descriptors: tuple[ProductSurfaceDescriptor, ...]) -> None:
        by_id: dict[str, ProductSurfaceDescriptor] = {}
        by_path: dict[tuple[str, str], str] = {}
        for descriptor in descriptors:
            if descriptor.surface_id in by_id:
                raise ValueError(
                    f"duplicate product surface: {descriptor.surface_id}"
                )
            by_id[descriptor.surface_id] = descriptor
            if descriptor.kind in {"api", "browser"}:
                key = (descriptor.kind, descriptor.path_or_name)
                existing = by_path.get(key)
                if existing is not None:
                    raise ValueError(
                        f"duplicate surface path {descriptor.path_or_name!r}: "
                        f"{existing}, {descriptor.surface_id}"
                    )
                by_path[key] = descriptor.surface_id
        self._descriptors = tuple(descriptors)
        self._by_id = by_id

    @property
    def descriptors(self) -> tuple[ProductSurfaceDescriptor, ...]:
        return self._descriptors

    def get(self, surface_id: str) -> ProductSurfaceDescriptor:
        try:
            return self._by_id[str(surface_id or "").strip()]
        except KeyError as exc:
            raise ValueError(f"unknown product surface: {surface_id}") from exc

    def descriptor_for_route(
        self,
        path: str,
    ) -> ProductSurfaceDescriptor | None:
        normalized = _normalize_path(path)
        matches = tuple(
            descriptor
            for descriptor in self._descriptors
            if descriptor.kind in {"api", "browser"}
            and _path_matches(descriptor.path_or_name, normalized)
        )
        if not matches:
            return None
        return sorted(
            matches,
            key=lambda descriptor: len(_match_prefix(descriptor.path_or_name)),
            reverse=True,
        )[0]

    def classify_route(
        self,
        *,
        method: str,
        path: str,
        route_name: str = "",
        router_module: str = "",
    ) -> RouteInventoryRow:
        normalized_method = str(method or "").upper()
        descriptor = self.descriptor_for_route(path)
        if descriptor is None:
            return RouteInventoryRow(
                method=normalized_method,
                path=_normalize_path(path),
                route_name=str(route_name or ""),
                router_module=str(router_module or ""),
                surface_id="",
                surface_class="unclassified",
                owning_pack_id="",
                required_profile_ids=(),
                mutating=normalized_method not in {"GET", "HEAD", "OPTIONS"},
                operator_visible=False,
            )
        return RouteInventoryRow(
            method=normalized_method,
            path=_normalize_path(path),
            route_name=str(route_name or ""),
            router_module=str(router_module or ""),
            surface_id=descriptor.surface_id,
            surface_class=descriptor.surface_class.value,
            owning_pack_id=descriptor.owning_pack_id,
            required_profile_ids=descriptor.profile_ids,
            mutating=(
                descriptor.mutating
                or normalized_method not in {"GET", "HEAD", "OPTIONS"}
            ),
            operator_visible=descriptor.operator_visible,
            compatibility_replacement=descriptor.replacement,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SURFACE_REGISTRY_SCHEMA_VERSION,
            "descriptors": [
                descriptor.to_dict() for descriptor in self._descriptors
            ],
        }

    def stable_hash(self) -> str:
        return _sha256_json(self.to_dict())


def route_inventory_for_app(
    app: Any,
    registry: ProductSurfaceRegistry,
) -> tuple[RouteInventoryRow, ...]:
    rows: list[RouteInventoryRow] = []
    for route in getattr(app, "routes", ()):
        path = str(
            getattr(route, "path_format", None)
            or getattr(route, "path", "")
            or ""
        )
        if not path:
            continue
        endpoint = getattr(route, "endpoint", None)
        module = str(
            getattr(endpoint, "__module__", "")
            or route.__class__.__module__
        )
        name = str(
            getattr(route, "name", "")
            or getattr(endpoint, "__name__", "")
            or ""
        )
        methods = tuple(
            sorted(
                str(method).upper()
                for method in (getattr(route, "methods", None) or {"MOUNT"})
            )
        )
        for method in methods:
            rows.append(
                registry.classify_route(
                    method=method,
                    path=path,
                    route_name=name,
                    router_module=module,
                )
            )
    return tuple(
        sorted(rows, key=lambda row: (row.path, row.method, row.route_name))
    )


def route_inventory_report(
    app: Any,
    registry: ProductSurfaceRegistry,
) -> dict[str, Any]:
    rows = route_inventory_for_app(app, registry)
    seen: set[tuple[str, str]] = set()
    duplicates: list[dict[str, str]] = []
    class_counts: dict[str, int] = {}
    for row in rows:
        key = (row.method, row.path)
        if key in seen:
            duplicates.append({"method": row.method, "path": row.path})
        seen.add(key)
        class_counts[row.surface_class] = class_counts.get(row.surface_class, 0) + 1
    payload = {
        "schema_version": "yuvin.route_inventory.v1",
        "routes": [row.to_dict() for row in rows],
        "route_count": len(rows),
        "class_counts": class_counts,
        "unclassified_route_count": sum(
            1 for row in rows if row.surface_class == "unclassified"
        ),
        "noncanonical_route_count": sum(
            1 for row in rows if row.surface_class != ProductSurfaceClass.CANONICAL.value
        ),
        "duplicate_route_count": len(duplicates),
        "duplicates": duplicates,
    }
    payload["route_inventory_hash"] = _sha256_json(payload)
    return payload


def validate_route_inventory(
    app: Any,
    registry: ProductSurfaceRegistry,
) -> dict[str, Any]:
    report = route_inventory_report(app, registry)
    if report["duplicate_route_count"]:
        raise ValueError(f"duplicate product routes: {report['duplicates']}")
    if report["unclassified_route_count"]:
        paths = [
            f"{row['method']} {row['path']}"
            for row in report["routes"]
            if row["surface_class"] == "unclassified"
        ]
        raise ValueError(f"unclassified product routes: {paths}")
    if report["noncanonical_route_count"]:
        paths = [
            f"{row['method']} {row['path']}"
            for row in report["routes"]
            if row["surface_class"] != ProductSurfaceClass.CANONICAL.value
        ]
        raise ValueError(f"noncanonical product routes: {paths}")
    return report


def default_product_surface_registry() -> ProductSurfaceRegistry:
    profile_ids = ("governance",)
    canonical = ProductSurfaceClass.CANONICAL

    def product_api(
        surface_id: str,
        path: str,
        *,
        mutating: bool = False,
    ) -> ProductSurfaceDescriptor:
        return ProductSurfaceDescriptor(
            surface_id,
            canonical,
            "api",
            path,
            "canonical_core",
            profile_ids,
            operator_visible=True,
            mutating=mutating,
        )

    return ProductSurfaceRegistry(
        (
            ProductSurfaceDescriptor(
                "browser.root",
                canonical,
                "browser",
                "/",
                "canonical_shell",
                profile_ids,
                operator_visible=True,
            ),
            ProductSurfaceDescriptor(
                "browser.console",
                canonical,
                "browser",
                "/console/*",
                "canonical_shell",
                profile_ids,
                operator_visible=True,
            ),
            ProductSurfaceDescriptor(
                "api.health",
                canonical,
                "api",
                "/api/health*",
                "canonical_core",
                profile_ids,
            ),
            ProductSurfaceDescriptor(
                "api.ready",
                canonical,
                "api",
                "/api/ready",
                "canonical_core",
                profile_ids,
            ),
            ProductSurfaceDescriptor(
                "api.action_proposals_v1",
                canonical,
                "api",
                "/api/v1/action-proposals*",
                "canonical_core",
                profile_ids,
                mutating=True,
            ),
            ProductSurfaceDescriptor(
                "api.actions_v1",
                canonical,
                "api",
                "/api/v1/actions*",
                "canonical_core",
                profile_ids,
                mutating=True,
            ),
            ProductSurfaceDescriptor(
                "api.action_cases_v2",
                canonical,
                "api",
                "/api/v2/action-cases*",
                "canonical_core",
                profile_ids,
                operator_visible=True,
            ),
            ProductSurfaceDescriptor(
                "api.commands_v2",
                canonical,
                "api",
                "/api/v2/commands*",
                "canonical_core",
                profile_ids,
                operator_visible=True,
            ),
            ProductSurfaceDescriptor(
                "api.intervention_cases_v2",
                canonical,
                "api",
                "/api/v2/intervention-cases*",
                "canonical_core",
                profile_ids,
                operator_visible=True,
            ),
            ProductSurfaceDescriptor(
                "api.reason_codes_v2",
                canonical,
                "api",
                "/api/v2/reason-codes",
                "canonical_core",
                profile_ids,
                operator_visible=True,
            ),
            ProductSurfaceDescriptor(
                "api.consequence_passports_v2",
                canonical,
                "api",
                "/api/v2/consequence-passports*",
                "canonical_core",
                profile_ids,
                operator_visible=True,
                mutating=True,
            ),
            ProductSurfaceDescriptor(
                "api.stripe_webhooks_v2",
                canonical,
                "api",
                "/api/v2/connectors/stripe/webhooks/*",
                "canonical_core",
                profile_ids,
                mutating=True,
            ),
            product_api(
                "api.governance_constitution_v2",
                "/api/v2/governance/constitution",
            ),
            product_api(
                "api.governance_constitution_bootstrap_v2",
                "/api/v2/governance/constitution/bootstrap",
                mutating=True,
            ),
            product_api(
                "api.governance_registry_reconciliation_v2",
                "/api/v2/governance/registry-reconciliation",
            ),
            product_api(
                "api.product_control_descriptor_v2",
                "/api/v2/product-control/{record_type}/commands/{command}/descriptor",
                mutating=True,
            ),
            product_api(
                "api.product_control_v2",
                "/api/v2/product-control/{record_type}/commands/{command}",
                mutating=True,
            ),
            product_api(
                "api.product_control_command_status_v2",
                "/api/v2/product-control/commands/{command_id}",
            ),
            product_api("api.session_v2", "/api/v2/session"),
            product_api("api.whoami_v2", "/api/v2/whoami"),
            product_api("api.home_v2", "/api/v2/home"),
            product_api("api.work_queue_v2", "/api/v2/work-queue"),
            product_api("api.workflow_packs_v2", "/api/v2/workflow-packs"),
            product_api(
                "api.workflow_pack_v2",
                "/api/v2/workflow-packs/{workflow_id}",
            ),
            product_api("api.guardrails_v2", "/api/v2/guardrails"),
            product_api("api.approval_routes_v2", "/api/v2/approval-routes"),
            product_api("api.integrations_v2", "/api/v2/integrations"),
            product_api("api.connectors_v2", "/api/v2/connectors"),
            product_api(
                "api.connector_action_qualification_v2",
                "/api/v2/connectors/{connector_id}/actions/{action_type}/qualification-campaigns",
                mutating=True,
            ),
            product_api(
                "api.connector_v2",
                "/api/v2/connectors/{connector_id}",
            ),
            product_api("api.evidence_sources_v2", "/api/v2/evidence-sources"),
            product_api(
                "api.outcome_verifications_v2",
                "/api/v2/outcome-verifications",
            ),
            product_api("api.identity_v2", "/api/v2/identity"),
            product_api("api.workers_v2", "/api/v2/workers"),
            product_api("api.readiness_v2", "/api/v2/readiness"),
            product_api("api.onboarding_v2", "/api/v2/onboarding"),
            product_api("api.sdk_v2", "/api/v2/sdk"),
            product_api(
                "api.workflow_qualifications_v2",
                "/api/v2/workflow-qualifications",
            ),
            product_api(
                "api.release_qualification_v2",
                "/api/v2/release-qualification",
            ),
            product_api("api.safety_cases_v2", "/api/v2/safety-cases"),
            product_api(
                "api.safety_case_v2",
                "/api/v2/safety-cases/{workflow_id}",
            ),
            product_api("api.audit_v2", "/api/v2/audit"),
            product_api("api.operations_v2", "/api/v2/operations"),
            product_api("api.developer_v2", "/api/v2/developer"),
            ProductSurfaceDescriptor(
                "api.profile_status",
                canonical,
                "api",
                "/api/profile/status",
                "canonical_core",
                profile_ids,
                operator_visible=True,
            ),
            ProductSurfaceDescriptor(
                "cli.yuvin",
                canonical,
                "cli",
                "yuvin",
                "canonical_core",
                profile_ids,
                operator_visible=True,
            ),
            ProductSurfaceDescriptor(
                "extension.vscode.yuvin_open_console",
                canonical,
                "extension",
                "yuvin.openConsole",
                "canonical_shell",
                profile_ids,
                operator_visible=True,
            ),
            ProductSurfaceDescriptor(
                "document.readme",
                canonical,
                "document",
                "README.md",
                "canonical_core",
                profile_ids,
                operator_visible=True,
            ),
        )
    )


def _normalize_path(path: str) -> str:
    value = str(path or "").strip() or "/"
    if not value.startswith("/"):
        value = f"/{value}"
    if len(value) > 1 and value.endswith("/"):
        value = value.rstrip("/")
    return value


def _match_prefix(pattern: str) -> str:
    normalized = _normalize_path(pattern)
    if normalized.endswith("/*"):
        return normalized[:-1]
    if normalized.endswith("*"):
        return normalized[:-1]
    if "{" in normalized:
        return normalized.split("{", 1)[0].rstrip("/")
    return normalized


def _path_matches(pattern: str, path: str) -> bool:
    normalized = _normalize_path(pattern)
    candidate = _normalize_path(path)
    if normalized.endswith("/*"):
        prefix = normalized[:-1].rstrip("/")
        return candidate == prefix or candidate.startswith(f"{prefix}/")
    if normalized.endswith("*"):
        return candidate.startswith(normalized[:-1])
    if "{" in normalized:
        pattern_segments = normalized.strip("/").split("/")
        candidate_segments = candidate.strip("/").split("/")
        if len(pattern_segments) != len(candidate_segments):
            return False
        return all(
            (
                pattern_segment.startswith("{")
                and pattern_segment.endswith("}")
                and bool(candidate_segment)
            )
            or pattern_segment == candidate_segment
            for pattern_segment, candidate_segment in zip(
                pattern_segments,
                candidate_segments,
                strict=True,
            )
        )
    return candidate == normalized


def _sha256_json(payload: Any) -> str:
    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


__all__ = [
    "ProductSurfaceClass",
    "ProductSurfaceDescriptor",
    "ProductSurfaceRegistry",
    "RouteInventoryRow",
    "SURFACE_REGISTRY_SCHEMA_VERSION",
    "default_product_surface_registry",
    "route_inventory_for_app",
    "route_inventory_report",
    "validate_route_inventory",
]
