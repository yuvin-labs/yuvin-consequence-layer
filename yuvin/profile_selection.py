"""Fail-closed selection of the sole Yuvin installation profile."""
from __future__ import annotations

import os
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from yuvin.installation_claim import claim_new_install_profile
from yuvin.installation_profile import ProfileSelectionDecision, hash_public_identifier
from yuvin.profiles import SOLE_PROFILE_ID, resolve_sole_profile
from yuvin.state_root_classifier import classify_state_root


PROFILE_SELECTION_POLICY_SCHEMA_VERSION = "yuvin.profile_selection_policy.v1"
PROFILE_ENV_KEYS = ("YUVIN_RUNTIME_PROFILE", "YUVIN_PROFILE")


def select_installation_profile(
    *,
    state_root: str | Path,
    explicit_profile_id: str = "",
    environ: Mapping[str, str] | None = None,
    admission_enabled: bool | None = None,
    created_by_release: str = "",
) -> ProfileSelectionDecision:
    env = os.environ if environ is None else environ
    root = Path(state_root).expanduser()
    selected_explicit = str(explicit_profile_id or "").strip() or _env_profile(env)
    if selected_explicit:
        resolve_sole_profile(selected_explicit)

    observation = classify_state_root(root)
    release_id = str(created_by_release or env.get("YUVIN_RELEASE_ID") or "yuvin")
    if _claimable_observation(observation):
        try:
            claim = claim_new_install_profile(
                root,
                created_by_release=release_id,
                profile_id=SOLE_PROFILE_ID,
                expected_before=observation,
            )
        except Exception:
            return _migration_required_decision(
                observation=observation,
                profile_chain_valid=False,
                diagnostics={"claim_or_recovery_failed": True},
            )
        if claim.record is not None:
            if claim.record.profile_id != SOLE_PROFILE_ID:
                return _migration_required_decision(
                    observation=observation,
                    persisted_profile_id=claim.record.profile_id,
                    persisted_generation=claim.record.generation,
                    installation_id_hash=hash_public_identifier(
                        claim.record.installation_id
                    ),
                    diagnostics={"persisted_profile_unsupported": True},
                )
            return ProfileSelectionDecision(
                effective_profile_id=SOLE_PROFILE_ID,
                persisted_profile_id=SOLE_PROFILE_ID,
                selection_source=(
                    "new_install_claim" if claim.claimed else "persisted_installation"
                ),
                state_root_classification=observation.classification,
                persistence_changed=claim.claimed,
                migration_required=False,
                state_root_observation_hash=claim.before.observation_hash,
                installation_id_hash=hash_public_identifier(
                    claim.record.installation_id
                ),
                persisted_generation=claim.record.generation,
                profile_chain_valid=True,
                action_mutation_count=claim.action_mutation_count,
                connector_invocation_count=claim.connector_invocation_count,
            )
        return _migration_required_decision(
            observation=observation,
            profile_chain_valid=False,
            diagnostics={"claim_or_recovery_rejected": True},
        )

    return _migration_required_decision(observation=observation)


def _claimable_observation(observation: Any) -> bool:
    if not observation.root_identity_hash:
        return False
    if observation.classification == "new":
        return bool(
            observation.writable
            and not observation.is_symlink_or_reparse_point
            and not observation.failure_reason
        )
    return _safe_persisted_observation(observation)


def _safe_persisted_observation(observation: Any) -> bool:
    return bool(
        observation.classification == "existing"
        and observation.root_existed
        and observation.writable
        and not observation.is_symlink_or_reparse_point
        and not observation.failure_reason
    )


def _migration_required_decision(
    *,
    observation: Any,
    persisted_profile_id: str | None = None,
    persisted_generation: int = 0,
    installation_id_hash: str = "",
    profile_chain_valid: bool = True,
    diagnostics: dict[str, Any] | None = None,
) -> ProfileSelectionDecision:
    return ProfileSelectionDecision(
        effective_profile_id="",
        persisted_profile_id=persisted_profile_id,
        selection_source="migration_required",
        state_root_classification=observation.classification,
        persistence_changed=False,
        migration_required=True,
        state_root_observation_hash=observation.observation_hash,
        installation_id_hash=installation_id_hash,
        persisted_generation=persisted_generation,
        profile_chain_valid=profile_chain_valid,
        diagnostics=diagnostics or {},
    )


def _env_profile(env: Mapping[str, str]) -> str:
    for key in PROFILE_ENV_KEYS:
        value = str(env.get(key, "") or "").strip()
        if value:
            return value
    return ""


__all__ = [
    "PROFILE_ENV_KEYS",
    "PROFILE_SELECTION_POLICY_SCHEMA_VERSION",
    "select_installation_profile",
]
