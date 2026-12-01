"""Atomic first-start installation claim for Phase 7."""
from __future__ import annotations

import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from yuvin.installation_profile import InstallationProfileRecord, StateRootObservation
from yuvin.installation_store import InstallationProfileStore
from yuvin.state_root_classifier import classify_state_root
from yuvin.state_root_markers import INSTALLATION_CLAIM_LOCK


INSTALLATION_CLAIM_SCHEMA_VERSION = "yuvin.installation_claim.v1"


@dataclass(frozen=True)
class InstallationClaimResult:
    claimed: bool
    record: InstallationProfileRecord | None
    before: StateRootObservation
    after: StateRootObservation
    action_mutation_count: int = 0
    connector_invocation_count: int = 0
    schema_version: str = INSTALLATION_CLAIM_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "claimed": self.claimed,
            "record": self.record.to_dict() if self.record else None,
            "before": self.before.to_dict(),
            "after": self.after.to_dict(),
            "action_mutation_count": self.action_mutation_count,
            "connector_invocation_count": self.connector_invocation_count,
        }


def claim_new_install_profile(
    state_root: str | Path,
    *,
    created_by_release: str,
    profile_id: str = "governance",
    actor_kind: str = "release",
    actor_id: str = "",
    command_id: str = "",
    crash_after: str = "",
    expected_before: StateRootObservation | None = None,
) -> InstallationClaimResult:
    before = classify_state_root(state_root)
    if expected_before is not None and not _same_observation(expected_before, before):
        return InstallationClaimResult(
            claimed=False,
            record=None,
            before=before,
            after=before,
        )
    root = Path(state_root).expanduser()
    store = InstallationProfileStore(state_root, created_by_release=created_by_release)
    recoverable_bootstrap = before.classification != "new" and store.bootstrap_recovery_possible(
        expected_root_identity_hash=before.root_identity_hash
    )
    if before.classification != "new" and not recoverable_bootstrap:
        if not _safe_existing_observation(before):
            return InstallationClaimResult(
                claimed=False,
                record=None,
                before=before,
                after=before,
            )
        status = store.status(
            expected_root_identity_hash=before.root_identity_hash
        )
        after = classify_state_root(root)
        if not _same_stable_root(before, after):
            return InstallationClaimResult(
                claimed=False,
                record=None,
                before=before,
                after=after,
            )
        if status.chain_valid and status.current is not None:
            return InstallationClaimResult(claimed=False, record=status.current, before=before, after=after)
        return InstallationClaimResult(claimed=False, record=None, before=before, after=after)
    root.mkdir(parents=True, exist_ok=True)
    claimed_root = classify_state_root(root)
    if not _valid_claim_transition(before, claimed_root):
        return InstallationClaimResult(
            claimed=False,
            record=None,
            before=before,
            after=claimed_root,
        )
    lock_path = root / INSTALLATION_CLAIM_LOCK
    lock_fd: int | None = None
    try:
        lock_fd = _acquire_claim_lock(lock_path)
    except FileExistsError:
        record = _wait_for_existing_record(root, created_by_release=created_by_release)
        after = classify_state_root(root)
        if not _same_stable_root(claimed_root, after):
            record = None
        return InstallationClaimResult(claimed=False, record=record, before=before, after=after)
    try:
        record = store.bootstrap_new_install(
            profile_id=profile_id,
            reason_code="new_install_default",
            actor_kind=actor_kind,
            actor_id=actor_id,
            command_id=command_id,
            crash_after=crash_after,
            expected_root_identity_hash=claimed_root.root_identity_hash,
        )
        after = classify_state_root(state_root)
        if not _same_stable_root(claimed_root, after):
            return InstallationClaimResult(
                claimed=False,
                record=None,
                before=before,
                after=after,
            )
        return InstallationClaimResult(claimed=True, record=record, before=before, after=after)
    finally:
        if lock_fd is not None:
            os.close(lock_fd)
        try:
            lock_path.unlink()
        except FileNotFoundError:
            pass


def _same_observation(
    expected: StateRootObservation,
    actual: StateRootObservation,
) -> bool:
    return bool(
        expected.classification == actual.classification
        and expected.root_existed == actual.root_existed
        and expected.writable == actual.writable
        and expected.is_symlink_or_reparse_point
        == actual.is_symlink_or_reparse_point
        and expected.failure_reason == actual.failure_reason
        and expected.root_identity_hash
        and expected.root_identity_hash == actual.root_identity_hash
    )


def _safe_existing_observation(observation: StateRootObservation) -> bool:
    return bool(
        observation.classification == "existing"
        and observation.root_existed
        and observation.writable
        and not observation.is_symlink_or_reparse_point
        and not observation.failure_reason
        and observation.root_identity_hash
    )


def _valid_claim_transition(
    before: StateRootObservation,
    claimed_root: StateRootObservation,
) -> bool:
    if before.classification not in {"new", "existing"}:
        return False
    if before.failure_reason or before.is_symlink_or_reparse_point:
        return False
    if not claimed_root.root_existed or not claimed_root.writable:
        return False
    if claimed_root.is_symlink_or_reparse_point or claimed_root.failure_reason:
        return False
    if claimed_root.classification not in {"new", "existing"}:
        return False
    if before.root_existed:
        return bool(
            before.root_identity_hash
            and before.root_identity_hash == claimed_root.root_identity_hash
        )
    return claimed_root.classification == "new" and bool(
        claimed_root.root_identity_hash
    )


def _same_stable_root(
    before: StateRootObservation,
    after: StateRootObservation,
) -> bool:
    return bool(
        before.root_existed
        and after.root_existed
        and before.root_identity_hash
        and before.root_identity_hash == after.root_identity_hash
        and after.classification in {"new", "existing"}
        and after.writable
        and not after.is_symlink_or_reparse_point
        and not after.failure_reason
    )


def _acquire_claim_lock(lock_path: Path) -> int:
    return os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)


def _wait_for_existing_record(root: Path, *, created_by_release: str) -> InstallationProfileRecord | None:
    store = InstallationProfileStore(root, created_by_release=created_by_release)
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        observation = classify_state_root(root)
        status = store.status(
            expected_root_identity_hash=observation.root_identity_hash
        )
        if status.chain_valid and status.current is not None:
            return status.current
        time.sleep(0.05)
    return None


__all__ = ["INSTALLATION_CLAIM_SCHEMA_VERSION", "InstallationClaimResult", "claim_new_install_profile"]
