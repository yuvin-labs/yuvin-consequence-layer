"""Final Consequence Layer product application factory."""
from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI

from yuvin.operator.middleware import (
    install_admin_mutation_middleware,
    install_trusted_principal_middleware,
)
from yuvin.operator.routes import mount_operator_routes
from yuvin.app_settings import YuvinAppSettings
from yuvin.service_container import YuvinServiceContainer, YuvinServiceOverrides
from yuvin.surface_registry import default_product_surface_registry, validate_route_inventory


def create_yuvin_app(
    settings: YuvinAppSettings | None = None,
    container: YuvinServiceContainer | None = None,
    overrides: YuvinServiceOverrides | None = None,
) -> FastAPI:
    resolved_settings = settings or YuvinAppSettings.resolve()
    selected_container = container or YuvinServiceContainer.build(resolved_settings, overrides=overrides)
    if selected_container.settings != resolved_settings:
        raise ValueError("container settings do not match the Consequence Layer app settings")
    registry = default_product_surface_registry()

    @asynccontextmanager
    async def _lifespan(app: FastAPI):
        await selected_container.lifecycle.startup()
        await selected_container.canonical_action_flow_service.start_background()
        try:
            yield
        finally:
            await selected_container.canonical_action_flow_service.stop_background()
            await selected_container.lifecycle.shutdown()

    app = FastAPI(
        title="Consequence Layer",
        version="0.1.0",
        docs_url="/docs" if resolved_settings.dev_api_docs_enabled else None,
        redoc_url="/redoc" if resolved_settings.dev_api_docs_enabled else None,
        openapi_url="/openapi.json" if resolved_settings.dev_api_docs_enabled else None,
        lifespan=_lifespan,
    )
    app.state.yuvin_factory_app = True
    app.state.yuvin_settings = resolved_settings
    app.state.yuvin_profile_decision = resolved_settings.profile_decision
    app.state.yuvin_operator_services = selected_container.operator_services
    app.state.yuvin_startup_gate_report = selected_container.lifecycle.startup_gate_report
    app.state.yuvin_surface_registry = registry

    install_trusted_principal_middleware(app)
    install_admin_mutation_middleware(app)
    mount_operator_routes(app, settings=resolved_settings)
    app.state.yuvin_route_inventory = validate_route_inventory(app, registry)
    app.state.yuvin_container_ownership = selected_container.ownership_report()
    return app


def yuvin_app_state(request_or_app: Any) -> Any:
    app = getattr(request_or_app, "app", request_or_app)
    return getattr(app, "state", None)


__all__ = ["create_yuvin_app", "yuvin_app_state"]
