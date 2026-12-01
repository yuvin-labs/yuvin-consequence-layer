"""Connector-bound action contract registries for canonical Yuvin intake."""
from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from yuvin.kernel.action_proposal_intake_contracts import (
    ConnectorActionContractSnapshotV2,
)


PRODUCTION_CONNECTOR_ACTION_KEYS = frozenset(
    {
        ("github", "close_issue"),
        ("github", "create_issue"),
        ("stripe", "issue_refund"),
    }
)
_PRODUCTION_DEFINITION_PATHS = (
    Path(__file__).resolve().parents[1]
    / "connectors"
    / "github"
    / "definitions"
    / "github.connector.v2.yaml",
    Path(__file__).resolve().parents[1]
    / "connectors"
    / "stripe"
    / "definitions"
    / "stripe.connector.v2.yaml",
)


class InMemoryConnectorContractRegistry:
    """Small immutable registry used by product and explicit test injection."""

    def __init__(
        self,
        snapshots: Iterable[ConnectorActionContractSnapshotV2] = (),
    ) -> None:
        self._snapshots: dict[
            tuple[str, str, str, str],
            ConnectorActionContractSnapshotV2,
        ] = {}
        self._active: dict[tuple[str, str], tuple[str, str, str, str]] = {}
        for snapshot in snapshots:
            self.add(snapshot)

    def add(self, snapshot: ConnectorActionContractSnapshotV2) -> None:
        key = (
            snapshot.connector_id,
            snapshot.connector_release_id,
            snapshot.connector_spec_hash,
            snapshot.action_type,
        )
        existing = self._snapshots.get(key)
        if existing is not None and existing.contract_hash != snapshot.contract_hash:
            raise ValueError("connector.contract_snapshot_drift")
        action_key = (snapshot.connector_id, snapshot.action_type)
        active_key = self._active.get(action_key)
        if active_key is not None and active_key != key:
            raise ValueError("connector.active_snapshot_ambiguous")
        self._snapshots[key] = snapshot
        self._active[action_key] = key

    def resolve(
        self,
        connector_id: str,
        action_type: str,
        *,
        connector_release_id: str = "",
        connector_spec_hash: str = "",
    ) -> ConnectorActionContractSnapshotV2:
        normalized_connector = str(connector_id or "").strip()
        normalized_action = str(action_type or "").strip()
        if not normalized_connector:
            raise ValueError("connector.unknown")
        if connector_release_id or connector_spec_hash:
            key = (
                normalized_connector,
                str(connector_release_id or "").strip(),
                str(connector_spec_hash or "").strip(),
                normalized_action,
            )
        else:
            key = self._active.get((normalized_connector, normalized_action))
        snapshot = self._snapshots.get(key) if key is not None else None
        if snapshot is not None:
            return snapshot
        if any(item[0] == normalized_connector for item in self._snapshots):
            raise ValueError("connector.action_not_declared")
        raise ValueError("connector.unknown")

    def snapshots(self) -> tuple[ConnectorActionContractSnapshotV2, ...]:
        return tuple(self._snapshots[key] for key in sorted(self._snapshots))


def production_connector_contract_registry() -> InMemoryConnectorContractRegistry:
    """Compile and return the exact three real actions packaged by Yuvin."""

    from yuvin.kernel.connector_definition_v2 import (
        compile_connector_definition,
        load_connector_definition,
    )

    snapshots: list[ConnectorActionContractSnapshotV2] = []
    for definition_path in _PRODUCTION_DEFINITION_PATHS:
        compiled = compile_connector_definition(
            load_connector_definition(definition_path),
            tenant_id="runtime-contract-registry",
            environment_id="governance",
            effective_from="2026-07-26T00:00:00Z",
            expires_at="2027-07-26T00:00:00Z",
        )
        snapshots.extend(compiled.action_contracts)
    actual_keys = {
        (snapshot.connector_id, snapshot.action_type)
        for snapshot in snapshots
    }
    if actual_keys != set(PRODUCTION_CONNECTOR_ACTION_KEYS):
        raise ValueError("connector.production_action_snapshot_mismatch")
    return InMemoryConnectorContractRegistry(snapshots)


__all__ = [
    "PRODUCTION_CONNECTOR_ACTION_KEYS",
    "InMemoryConnectorContractRegistry",
    "production_connector_contract_registry",
]
