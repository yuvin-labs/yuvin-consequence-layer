"""Shared configuration for the canonical Yuvin test suite."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

from yuvin.kernel.action_proposal_intake_contracts import (
    ConnectorActionContractSnapshotV2,
    sha256_payload,
)
from yuvin.kernel.connector_contract_registry import (
    InMemoryConnectorContractRegistry,
)


ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault("PYTEST_DEBUG_TEMPROOT", str(ROOT / ".pytest_tmp"))


@pytest.fixture
def fake_connector_contract_registry() -> InMemoryConnectorContractRegistry:
    """Construct deterministic connector fakes only inside the test suite."""

    fake_payment_spec = sha256_payload(
        {
            "connector": "fake_payment",
            "release": "fake-payment@1",
            "actions": ["issue_refund"],
        }
    )
    fake_travel_spec = sha256_payload(
        {
            "connector": "fake_travel",
            "release": "fake-travel@1",
            "actions": ["book_ticket"],
        }
    )
    return InMemoryConnectorContractRegistry(
        (
            ConnectorActionContractSnapshotV2(
                connector_id="fake_payment",
                connector_release_id="fake-payment@1",
                connector_spec_hash=fake_payment_spec,
                action_type="issue_refund",
                risk_tier="standard",
                approval_required=False,
                effect_bearing=True,
                readback_required=True,
                idempotency_fields=("order_id",),
                target_schema={"required": ["order_id"]},
                parameter_schema={"required": ["order_id", "reason"]},
                allowed_agent_supplied_fields=("order_id", "reason"),
                trusted_resolver_fields=(
                    "customer_id",
                    "refundable_amount_cents",
                    "currency",
                ),
                kernel_generated_fields=("effect_token",),
                secret_reference_fields=(),
                evidence_requirements=("refund_proof",),
                readback_identity_fields=("order_id",),
                canonical_source_identity_rules={"order_id": "$.order_id"},
                connector_implementation_hash=sha256_payload(
                    {
                        "connector": "fake_payment",
                        "implementation": "deterministic_fake_payment_v1",
                    }
                ),
            ),
            ConnectorActionContractSnapshotV2(
                connector_id="fake_travel",
                connector_release_id="fake-travel@1",
                connector_spec_hash=fake_travel_spec,
                action_type="book_ticket",
                risk_tier="standard",
                approval_required=True,
                effect_bearing=True,
                readback_required=True,
                idempotency_fields=("trip_id",),
                target_schema={"required": ["trip_id"]},
                parameter_schema={
                    "required": ["trip_id", "traveler_id", "route"]
                },
                allowed_agent_supplied_fields=(
                    "trip_id",
                    "traveler_id",
                    "route",
                ),
                trusted_resolver_fields=(
                    "policy_tier",
                    "budget_remaining",
                ),
                kernel_generated_fields=("effect_token",),
                secret_reference_fields=(),
                evidence_requirements=("travel_policy",),
                readback_identity_fields=("trip_id",),
                canonical_source_identity_rules={"trip_id": "$.trip_id"},
                connector_implementation_hash=sha256_payload(
                    {
                        "connector": "fake_travel",
                        "implementation": "deterministic_fake_travel_v1",
                    }
                ),
            ),
        )
    )
