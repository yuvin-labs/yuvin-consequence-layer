"""Middleware installed by the canonical Yuvin operator application."""
from __future__ import annotations

from typing import Callable

from fastapi import FastAPI, Request

from yuvin.operator.action_service import install_trusted_principal_middleware


def install_admin_mutation_middleware(app: FastAPI) -> None:
    """Install the canonical command boundary once.

    Typed operator command routers enforce principal, expected-state and
    version checks.  No retired runtime policy or executor is retained.
    """

    if getattr(app.state, "yuvin_admin_mutation_gate_installed", False):
        return
    app.state.yuvin_admin_mutation_gate_installed = True

    @app.middleware("http")
    async def _canonical_operator_mutation_boundary(
        request: Request,
        call_next: Callable,
    ):
        return await call_next(request)


__all__ = [
    "install_admin_mutation_middleware",
    "install_trusted_principal_middleware",
]
