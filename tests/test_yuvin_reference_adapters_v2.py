"""Absence and replacement contract for retired direct provider adapters."""
from __future__ import annotations


def test_retired_direct_reference_adapters_are_not_public() -> None:
    import yuvin.kernel.connector_reference_adapters_v2 as observations

    retired = {"GitHubIssueAdapterV2", "StripeRefundAdapterV2"}

    assert retired.isdisjoint(vars(observations))
    assert retired.isdisjoint(observations.__all__)


def test_selected_connectors_use_canonical_runtime_factories() -> None:
    from yuvin.connectors import supported_connector_ids
    from yuvin.connectors.github.runtime_binding import (
        github_create_issue_runtime_factory,
    )
    from yuvin.connectors.stripe.runtime_binding import (
        stripe_refund_runtime_factory,
    )

    github = github_create_issue_runtime_factory()
    stripe = stripe_refund_runtime_factory()

    assert supported_connector_ids() == ("github", "stripe")
    assert (github.key.connector_id, github.key.action_type) == (
        "github",
        "create_issue",
    )
    assert (stripe.key.connector_id, stripe.key.action_type) == (
        "stripe",
        "issue_refund",
    )


def test_reference_module_retains_observation_contracts_only() -> None:
    from yuvin.kernel.connector_reference_adapters_v2 import (
        PROVIDER_MUTATION_OBSERVATION_SCHEMA_VERSION,
        SOURCE_READ_OBSERVATION_SCHEMA_VERSION,
        ProviderMutationObservationV1,
        SourceReadObservationV2,
    )

    assert PROVIDER_MUTATION_OBSERVATION_SCHEMA_VERSION.endswith(".v1")
    assert SOURCE_READ_OBSERVATION_SCHEMA_VERSION.endswith(".v2")
    assert ProviderMutationObservationV1.__name__ == "ProviderMutationObservationV1"
    assert SourceReadObservationV2.__name__ == "SourceReadObservationV2"
