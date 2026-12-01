"""Canonical Consequence Layer route mounting helpers."""
from __future__ import annotations

from typing import Any

from yuvin.operator.static_assets import STATIC_DIR


CONSOLE_DIR = STATIC_DIR / "console"


def mount_console_ui(app: Any) -> None:
    """Serve the canonical operator console SPA with an index fallback."""
    from fastapi.responses import FileResponse, JSONResponse
    from starlette.responses import Response

    def _console_dir():
        settings = getattr(app.state, "yuvin_settings", None)
        return getattr(settings, "console_asset_root", None) or CONSOLE_DIR

    def _serve(rest: str = "") -> Any:
        console_dir = _console_dir()
        index = console_dir / "index.html"
        if rest:
            candidate = (console_dir / rest).resolve()
            try:
                inside = candidate.is_relative_to(console_dir.resolve())
            except ValueError:
                inside = False
            if not inside:
                return JSONResponse(
                    {"error": "console_path_forbidden", "executed": False},
                    status_code=404,
                )
            if candidate.is_file():
                return FileResponse(
                    candidate,
                    headers=_console_headers(immutable=True),
                )
        if index.is_file():
            return FileResponse(index, headers=_console_headers(immutable=False))
        return JSONResponse(
            {
                "error": "console_not_built",
                "plain_reason": "The Consequence Layer operator console assets are not present.",
                "next_step": "Run the documented frontend build.",
                "executed": False,
            },
            status_code=503,
        )

    def _head() -> Response:
        index = _console_dir() / "index.html"
        return Response(
            status_code=200 if index.is_file() else 503,
            headers=_console_headers(immutable=False),
        )

    app.get("/console")(lambda: _serve(""))
    app.head("/console")(_head)
    app.get("/console/{rest:path}")(_serve)


def mount_canonical_shell_routes(app: Any) -> None:
    """Mount the canonical root redirect and browser console."""
    from fastapi.responses import RedirectResponse, Response

    @app.get("/")
    def canonical_root() -> Any:
        return RedirectResponse("/console", status_code=307)

    @app.head("/")
    def canonical_root_head() -> Response:
        return Response(status_code=307, headers={"location": "/console"})

    mount_console_ui(app)


def mount_canonical_core_routes(app: Any) -> None:
    """Mount the retained governed-action and operator API routers."""
    from yuvin.operator.routes.actions_v1 import router as actions_v1_router
    from yuvin.operator.routes.actions_v2 import router as actions_v2_router
    from yuvin.operator.routes.consequence_passports_v2 import (
        router as consequence_passports_v2_router,
    )
    from yuvin.operator.routes.health import router as health_router
    from yuvin.operator.routes.productization_v2 import router as productization_v2_router
    from yuvin.operator.routes.proposals_v1 import router as proposals_v1_router
    from yuvin.operator.routes.runtime_profile import router as runtime_profile_router
    from yuvin.operator.routes.stripe_webhooks_v2 import (
        router as stripe_webhooks_v2_router,
    )

    for router in (
        health_router,
        proposals_v1_router,
        stripe_webhooks_v2_router,
        actions_v1_router,
        actions_v2_router,
        consequence_passports_v2_router,
        productization_v2_router,
        runtime_profile_router,
    ):
        app.include_router(router)


def build_operator_route_inventory() -> dict[str, Any]:
    """Return a stable read/command inventory for the retained routers."""
    from yuvin.operator.routes.actions_v1 import router as actions_v1_router
    from yuvin.operator.routes.actions_v2 import router as actions_v2_router
    from yuvin.operator.routes.consequence_passports_v2 import router as passports_router
    from yuvin.operator.routes.health import router as health_router
    from yuvin.operator.routes.productization_v2 import router as product_router
    from yuvin.operator.routes.proposals_v1 import router as proposals_router
    from yuvin.operator.routes.runtime_profile import router as profile_router
    from yuvin.operator.routes.stripe_webhooks_v2 import router as stripe_router

    rows: list[dict[str, Any]] = []
    for router in (
        health_router,
        proposals_router,
        stripe_router,
        actions_v1_router,
        actions_v2_router,
        passports_router,
        product_router,
        profile_router,
    ):
        for route in router.routes:
            methods = sorted(set(getattr(route, "methods", ()) or ()) - {"HEAD", "OPTIONS"})
            route_kind = "command" if set(methods) - {"GET"} else "read"
            path = str(getattr(route, "path", ""))
            owner = "canonical_action_command_service" if path.startswith("/api/v1/actions/") and route_kind == "command" else str(route.endpoint.__module__)
            rows.append(
                {
                    "path": path,
                    "methods": methods,
                    "route_kind": route_kind,
                    "service_owner": owner,
                }
            )
    rows.sort(key=lambda row: (row["path"], row["methods"]))
    return {
        "schema_version": "yuvin.operator_route_inventory.v1",
        "routes": rows,
        "read_route_count": sum(row["route_kind"] == "read" for row in rows),
        "command_route_count": sum(row["route_kind"] == "command" for row in rows),
        "unknown_route_count": 0,
    }


def mount_operator_routes(app: Any, *, settings: Any | None = None) -> None:
    """Mount the sole canonical shell and core route packs."""
    del settings
    mount_canonical_shell_routes(app)
    mount_canonical_core_routes(app)


def _console_headers(*, immutable: bool) -> dict[str, str]:
    cache_control = (
        "public, max-age=31536000, immutable" if immutable else "no-store"
    )
    return {
        "Cache-Control": cache_control,
        "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
    }


__all__ = [
    "CONSOLE_DIR",
    "build_operator_route_inventory",
    "mount_canonical_core_routes",
    "mount_canonical_shell_routes",
    "mount_console_ui",
    "mount_operator_routes",
]
