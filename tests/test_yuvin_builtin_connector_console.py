from __future__ import annotations

import json
from pathlib import Path

import pytest

from yuvin.kernel.connector.catalog import (
    built_in_connector_descriptor,
    built_in_connector_summaries,
)
from tests.test_yuvin_product_api_v2 import _client
from tests.test_yuvin_actions_v1_api import _headers


ROOT = Path(__file__).resolve().parents[1]


def _action_ids(connector_id: str) -> set[str]:
    return {
        str(item["action_type"])
        for item in built_in_connector_descriptor(connector_id)["actions"]
    }


def test_builtin_connector_catalog_projects_exact_runtime_contracts():
    github = built_in_connector_descriptor("github")
    stripe = built_in_connector_descriptor("stripe")

    assert github["action_count"] == 2
    assert github["external_campaign_action_count"] == 2
    assert github["full_matrix_qualified_action_count"] == 0
    assert stripe["action_count"] == 1
    assert stripe["external_campaign_action_count"] == 1
    assert stripe["full_matrix_qualified_action_count"] == 0
    assert stripe["external_sandbox_functional_action_count"] == 1
    assert _action_ids("github") == {"create_issue", "close_issue"}
    assert _action_ids("stripe") == {"issue_refund"}
    assert github["qualification"]["production_certified"] is False
    assert stripe["qualification"]["production_certified"] is False
    for descriptor in (github, stripe):
        assert descriptor["required_matrix_dimension_count"] == 13
        assert descriptor["status"] != "qualified"

    with pytest.raises(KeyError):
        built_in_connector_descriptor("cloud_iam")
    with pytest.raises(KeyError):
        built_in_connector_descriptor("jira")


def test_builtin_connector_projection_is_secret_free_and_honest():
    payload = json.dumps(built_in_connector_summaries()).lower()

    assert "sk_test_" not in payload
    assert "github_pat_" not in payload
    assert "ghp_" not in payload
    assert "credential_value_exposed\": true" not in payload
    assert "production_certified\": true" not in payload
    assert "partially_qualified" in payload


def test_connector_package_documents_and_definitions_are_colocated():
    for connector_id in ("github", "stripe"):
        descriptor = built_in_connector_descriptor(connector_id)
        package_root = (
            ROOT
            / "yuvin"
            / "connectors"
            / connector_id
        )
        assert (package_root / "connector.package.v1.json").is_file()
        assert (package_root / "README.md").is_file()
        for document in descriptor["documentation"]:
            assert (ROOT / str(document["path"])).is_file(), document

    assert (
        ROOT
        / "yuvin"
        / "connectors"
        / "github"
        / "definitions"
        / "github.connector.v2.yaml"
    ).is_file()
    assert (
        ROOT
        / "yuvin"
        / "connectors"
        / "stripe"
        / "definitions"
        / "stripe.connector.v2.yaml"
    ).is_file()


def test_selected_connector_package_does_not_export_effect_ports():
    import yuvin.connectors as connectors

    assert not hasattr(connectors, "GitHubRepositoryAdapterV2")
    assert not hasattr(connectors, "StripePaymentsAdapterV2")
    assert not hasattr(connectors, "StripePlatformAdapterV3")


def test_product_api_exposes_builtin_connector_list_and_detail():
    client = _client()

    listed = client.get(
        "/api/v2/connectors",
        headers=_headers("connector-catalog-list"),
    )
    github = client.get(
        "/api/v2/connectors/github",
        headers=_headers("connector-catalog-github"),
    )
    stripe = client.get(
        "/api/v2/connectors/stripe",
        headers=_headers("connector-catalog-stripe"),
    )
    incubating = client.get(
        "/api/v2/connectors/cloud_iam",
        headers=_headers("connector-catalog-incubating"),
    )
    missing = client.get(
        "/api/v2/connectors/not-built-in",
        headers=_headers("connector-catalog-missing"),
    )

    assert listed.status_code == 200
    summaries = listed.json()["data"]["built_in_connectors"]
    assert [(item["connector_id"], item["action_count"]) for item in summaries] == [
        ("github", 2),
        ("stripe", 1),
    ]
    assert github.status_code == 200
    assert github.json()["data"]["built_in_connector"]["action_count"] == 2
    assert stripe.status_code == 200
    assert stripe.json()["data"]["built_in_connector"]["webhook"][
        "durable_before_acknowledgement"
    ] is True
    assert incubating.status_code == 404
    assert missing.status_code == 404
