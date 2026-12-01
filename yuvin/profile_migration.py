"""Read-only profile status for the explicit state export/import boundary."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from yuvin.installation_store import InstallationProfileStore
from yuvin.state_root_classifier import classify_state_root


def profile_status(state_root: str | Path, *, created_by_release: str = "phase7") -> dict[str, Any]:
    observation = classify_state_root(state_root)
    store_status = InstallationProfileStore(state_root, created_by_release=created_by_release).status()
    return {
        "schema_version": "yuvin.profile_status.v1",
        "database_inspection_mode": "read_only",
        "recovery_mode": "backup_then_canonical_import",
        "recovery_commands": (
            "yuvin state export --state-root <path> --export-root <path> "
            "--command-id <id> --recipient-public-key-file <path>",
            "yuvin state import --export-manifest <path> "
            "--target-state-root <path> --command-id <id> "
            "--recipient-private-key-file <path>",
        ),
        "bootstrap_recovery_intent_required": True,
        "orphan_bootstrap_sidecars_fail_closed": True,
        "state_root_observation": observation.to_dict(),
        "installation_profile": store_status.to_dict(),
        "secret_values": "<never emitted>",
    }


__all__ = ["profile_status"]
