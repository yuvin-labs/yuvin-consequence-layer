"""Known Yuvin/IGM state-root markers for fail-closed classification."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import PurePosixPath


STATE_ROOT_MARKERS_SCHEMA_VERSION = "yuvin.state_root_markers.v1"


@dataclass(frozen=True)
class StateRootMarker:
    marker_id: str
    relative_path: str
    existing_state: bool = True
    internal_control_file: bool = False


INSTALLATION_PROFILE_DB = "installation_profile.sqlite3"
INSTALLATION_PROFILE_WAL = f"{INSTALLATION_PROFILE_DB}-wal"
INSTALLATION_PROFILE_SHM = f"{INSTALLATION_PROFILE_DB}-shm"
INSTALLATION_PROFILE_JOURNAL = f"{INSTALLATION_PROFILE_DB}-journal"
INSTALLATION_BOOTSTRAP_INTENT_MARKER = ".yuvin_installation_bootstrap_intent.json"
INSTALLATION_BOOTSTRAP_INTENT_TMP_MARKER = f"{INSTALLATION_BOOTSTRAP_INTENT_MARKER}.tmp"
INSTALLATION_BINDING_MARKER = ".yuvin_installation_binding.json"
INSTALLATION_BINDING_TMP_MARKER = f"{INSTALLATION_BINDING_MARKER}.tmp"
INSTALLATION_BINDING_STAGED_MARKER = ".yuvin_installation_binding.json.staged"
INSTALLATION_BINDING_STAGED_TMP_MARKER = f"{INSTALLATION_BINDING_STAGED_MARKER}.tmp"
INSTALLATION_CLAIM_LOCK = ".yuvin_installation_claim.lock"
MIGRATION_PROVENANCE_MARKER = ".yuvin-migration-provenance"

KNOWN_STATE_ROOT_MARKERS: tuple[StateRootMarker, ...] = (
    StateRootMarker("installation_profile_db", INSTALLATION_PROFILE_DB, internal_control_file=True),
    StateRootMarker("installation_profile_wal", INSTALLATION_PROFILE_WAL, internal_control_file=True),
    StateRootMarker("installation_profile_shm", INSTALLATION_PROFILE_SHM, internal_control_file=True),
    StateRootMarker("installation_profile_journal", INSTALLATION_PROFILE_JOURNAL, internal_control_file=True),
    StateRootMarker(
        "installation_bootstrap_intent_marker",
        INSTALLATION_BOOTSTRAP_INTENT_MARKER,
        internal_control_file=True,
    ),
    StateRootMarker(
        "installation_bootstrap_intent_tmp_marker",
        INSTALLATION_BOOTSTRAP_INTENT_TMP_MARKER,
        internal_control_file=True,
    ),
    StateRootMarker("installation_binding_marker", INSTALLATION_BINDING_MARKER, internal_control_file=True),
    StateRootMarker("installation_binding_tmp_marker", INSTALLATION_BINDING_TMP_MARKER, internal_control_file=True),
    StateRootMarker("installation_binding_staged_marker", INSTALLATION_BINDING_STAGED_MARKER, internal_control_file=True),
    StateRootMarker(
        "installation_binding_staged_tmp_marker",
        INSTALLATION_BINDING_STAGED_TMP_MARKER,
        internal_control_file=True,
    ),
    StateRootMarker("installation_claim_lock", INSTALLATION_CLAIM_LOCK, internal_control_file=True),
    StateRootMarker(
        "migration_provenance_marker",
        MIGRATION_PROVENANCE_MARKER,
        internal_control_file=True,
    ),
    StateRootMarker("canonical_action_state_db", "action_state.sqlite3"),
    StateRootMarker("canonical_action_state_wal", "action_state.sqlite3-wal"),
    StateRootMarker("canonical_action_state_shm", "action_state.sqlite3-shm"),
    StateRootMarker("phase3_action_state_db", "canonical_action_state.sqlite3"),
    StateRootMarker("phase5_action_state_db", "actions.sqlite3"),
    StateRootMarker("agent_os_receipts", "agent_os_receipts.jsonl"),
    StateRootMarker("receipt_journal", "receipts"),
    StateRootMarker("legacy_runs", "runs"),
    StateRootMarker("legacy_igm_data", "igm_data"),
    StateRootMarker("proof_holds", "proof_holds.sqlite3"),
    StateRootMarker("command_journal", "action_command_journal.sqlite3"),
    StateRootMarker("command_work", "action_command_work.sqlite3"),
    StateRootMarker("effect_reservations", "effect_reservations.sqlite3"),
    StateRootMarker("semantic_locks", "semantic_locks.sqlite3"),
    StateRootMarker("obligations", "obligations.sqlite3"),
)


def marker_for_entry(entry_name: str) -> StateRootMarker | None:
    normalized = PurePosixPath(str(entry_name).replace("\\", "/")).as_posix().strip("/")
    for marker in KNOWN_STATE_ROOT_MARKERS:
        if normalized == marker.relative_path:
            return marker
    return None


def internal_control_entry_names() -> frozenset[str]:
    return frozenset(marker.relative_path for marker in KNOWN_STATE_ROOT_MARKERS if marker.internal_control_file)


__all__ = [
    "INSTALLATION_BINDING_MARKER",
    "INSTALLATION_BINDING_STAGED_MARKER",
    "INSTALLATION_BINDING_STAGED_TMP_MARKER",
    "INSTALLATION_BINDING_TMP_MARKER",
    "INSTALLATION_BOOTSTRAP_INTENT_MARKER",
    "INSTALLATION_BOOTSTRAP_INTENT_TMP_MARKER",
    "INSTALLATION_CLAIM_LOCK",
    "INSTALLATION_PROFILE_DB",
    "INSTALLATION_PROFILE_JOURNAL",
    "INSTALLATION_PROFILE_SHM",
    "INSTALLATION_PROFILE_WAL",
    "MIGRATION_PROVENANCE_MARKER",
    "KNOWN_STATE_ROOT_MARKERS",
    "STATE_ROOT_MARKERS_SCHEMA_VERSION",
    "StateRootMarker",
    "internal_control_entry_names",
    "marker_for_entry",
]
