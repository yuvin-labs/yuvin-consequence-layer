"""Errors raised by governance contract validation."""
from __future__ import annotations


class GovernanceContractError(ValueError):
    """Raised when a contract would violate governance."""


__all__ = ["GovernanceContractError"]
