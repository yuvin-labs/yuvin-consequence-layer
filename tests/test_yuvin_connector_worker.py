from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest


def _grant(*, request_hash: str):
    from yuvin.kernel.connector_worker import PreparedDispatchGrantV1

    return PreparedDispatchGrantV1(
        tenant_id="tenant-a",
        action_id="action-1",
        attempt_id="attempt-1",
        connector_id="github",
        connector_release_id="github@2026-07",
        connector_bundle_hash="sha256:bundle",
        action_contract_hash="sha256:contract",
        connection_id="conn-1",
        connection_binding_hash="sha256:binding",
        deployment_id="deploy-1",
        worker_id="worker-1",
        operation_id="create_issue",
        effect_id="effect-1",
        idempotency_key="idempotency-1",
        request_hash=request_hash,
        readback_plan_id="readback-1",
        canonical_state="EXECUTING",
        attempt_status="DISPATCH_STARTED",
    )


def _lease(*, now: datetime):
    from yuvin.kernel.connector_connections import CredentialLeaseV1

    return CredentialLeaseV1(
        lease_id="lease-1",
        tenant_id="tenant-a",
        connection_id="conn-1",
        connector_id="github",
        connector_release_id="github@2026-07",
        binding_hash="sha256:binding",
        deployment_id="deploy-1",
        worker_id="worker-1",
        action_id="action-1",
        attempt_id="attempt-1",
        secret_names=("github_token_ref",),
        issued_at=now.isoformat(),
        expires_at=(now + timedelta(minutes=2)).isoformat(),
        _secrets={"github_token_ref": "never-serialize-this"},
    )


def test_worker_requires_one_time_exact_capability_before_adapter_call(tmp_path: Path):
    from yuvin.kernel.action_proposal_intake_contracts import sha256_payload
    from yuvin.kernel.connector_worker import (
        DispatchCapabilityAuthority,
        LocalConnectorWorker,
        SQLiteDispatchReplayStore,
    )

    request = {"repository_id": "repo-1", "title": "hello", "body": "body"}
    now = datetime(2026, 7, 26, 4, 0, tzinfo=timezone.utc)
    authority = DispatchCapabilityAuthority(signing_key=b"unit-test-signing-key-32-bytes!!")
    token = authority.issue(
        _grant(request_hash=sha256_payload(request)),
        ttl_seconds=60,
        now=now,
    )
    calls: list[dict] = []

    def adapter(payload, credentials):
        calls.append(dict(payload))
        assert credentials == {"github_token_ref": "never-serialize-this"}
        return {"provider_id": "issue-1", "state": "open"}

    worker = LocalConnectorWorker(
        worker_id="worker-1",
        deployment_id="deploy-1",
        authority=authority,
        replay_store=SQLiteDispatchReplayStore(tmp_path / "replay.sqlite3"),
        adapters={("github", "create_issue"): adapter},
    )
    observation = worker.dispatch(
        token=token,
        request=request,
        credential_lease=_lease(now=now),
        now=now + timedelta(seconds=1),
    )
    assert observation["status"] == "response_observed"
    assert observation["provider_call_count"] == 1
    assert observation["effect_may_have_occurred"] is True
    assert "provider_id" not in observation
    assert "never-serialize-this" not in str(observation)
    assert len(calls) == 1

    with pytest.raises(ValueError, match="replay"):
        worker.dispatch(
            token=token,
            request=request,
            credential_lease=_lease(now=now),
            now=now + timedelta(seconds=2),
        )
    assert len(calls) == 1


@pytest.mark.parametrize(
    ("mutation", "reason"),
    [
        (lambda request, now: ({"repository_id": "repo-other"}, now), "request_hash"),
        (lambda request, now: (request, now + timedelta(seconds=61)), "expired"),
    ],
)
def test_worker_rejects_mismatch_or_expiry_with_zero_provider_calls(
    tmp_path: Path, mutation, reason: str
):
    from yuvin.kernel.action_proposal_intake_contracts import sha256_payload
    from yuvin.kernel.connector_worker import (
        DispatchCapabilityAuthority,
        LocalConnectorWorker,
        SQLiteDispatchReplayStore,
    )

    request = {"repository_id": "repo-1"}
    now = datetime(2026, 7, 26, 4, 0, tzinfo=timezone.utc)
    authority = DispatchCapabilityAuthority(signing_key=b"unit-test-signing-key-32-bytes!!")
    token = authority.issue(
        _grant(request_hash=sha256_payload(request)),
        ttl_seconds=60,
        now=now,
    )
    calls = []
    worker = LocalConnectorWorker(
        worker_id="worker-1",
        deployment_id="deploy-1",
        authority=authority,
        replay_store=SQLiteDispatchReplayStore(tmp_path / f"{reason}.sqlite3"),
        adapters={("github", "create_issue"): lambda payload, credentials: calls.append(payload)},
    )
    changed_request, changed_now = mutation(request, now)
    with pytest.raises(ValueError, match=reason):
        worker.dispatch(
            token=token,
            request=changed_request,
            credential_lease=_lease(now=now),
            now=changed_now,
        )
    assert calls == []


def test_capability_rejects_non_membrane_dispatch_grant():
    from yuvin.kernel.action_proposal_intake_contracts import sha256_payload
    from yuvin.kernel.connector_worker import (
        DispatchCapabilityAuthority,
        PreparedDispatchGrantV1,
    )

    request_hash = sha256_payload({"ok": True})
    invalid = PreparedDispatchGrantV1(
        **{
            **_grant(request_hash=request_hash).to_dict(),
            "canonical_state": "RESERVED",
        }
    )
    authority = DispatchCapabilityAuthority(signing_key=b"unit-test-signing-key-32-bytes!!")
    with pytest.raises(ValueError, match="canonical_state"):
        authority.issue(
            invalid,
            ttl_seconds=30,
            now=datetime(2026, 7, 26, tzinfo=timezone.utc),
        )


def test_canonical_membrane_executor_bridge_binds_compiler_connection_and_worker(
    tmp_path: Path,
):
    from yuvin.kernel.action_execution_attempts import (
        ExecutionAttemptContext,
    )
    from yuvin.kernel.action_proposal_intake_contracts import sha256_payload
    from yuvin.kernel.connector_connections import (
        ConnectorCredentialBroker,
        EncryptedDeveloperSecretProvider,
        SQLiteConnectionBindingStore,
    )
    from yuvin.kernel.connector_definition_v2 import (
        compile_connector_definition,
    )
    from yuvin.kernel.connector_worker import (
        CanonicalWorkerExecutorBridge,
        DispatchCapabilityAuthority,
        LocalConnectorWorker,
        SQLiteDispatchReplayStore,
    )
    from tests.test_yuvin_connector_definition_v2 import _valid_definition
    from tests.test_yuvin_connector_connections import _binding

    now = datetime(2026, 7, 26, 5, 0, tzinfo=timezone.utc)
    definition = _valid_definition()
    definition["connector"]["id"] = "github"
    definition["connector"]["release"] = "github@2026-07"
    definition["connector"]["source_system"] = "github"
    definition["connector"]["implementation_identity"]["connector"] = "github"
    definition["connector"]["spec_identity"]["connector"] = "github"
    definition["connector"]["spec_identity"]["release"] = "github@2026-07"
    definition["connector"]["spec_identity"]["actions"] = ["create_issue"]
    definition["actions"][0]["id"] = "create_issue"
    compiled = compile_connector_definition(
        definition,
        tenant_id="tenant-a",
        environment_id="sandbox",
        effective_from="2026-07-26T00:00:00Z",
        expires_at="2027-07-26T00:00:00Z",
    )
    store = SQLiteConnectionBindingStore(tmp_path / "bindings.sqlite3")
    binding = store.create(_binding())
    provider = EncryptedDeveloperSecretProvider(tmp_path / "secrets")
    provider.put(binding.secret_refs[0], "worker-only")
    broker = ConnectorCredentialBroker(
        binding_store=store,
        secret_providers={"developer_encrypted": provider},
    )
    authority = DispatchCapabilityAuthority(
        signing_key=b"unit-test-signing-key-32-bytes!!"
    )
    calls = []
    worker = LocalConnectorWorker(
        worker_id="worker-1",
        deployment_id="deploy-1",
        authority=authority,
        replay_store=SQLiteDispatchReplayStore(tmp_path / "replays.sqlite3"),
        adapters={
            ("github", "create_issue"): lambda request, credentials: calls.append(
                (request, credentials)
            )
            or {"id": "provider-1"}
        },
    )
    request = {"account_id": "repo-id-1", "title": "hello", "body": "body"}
    bridge = CanonicalWorkerExecutorBridge(
        compiled=compiled,
        action_type="create_issue",
        binding=binding,
        credential_broker=broker,
        capability_authority=authority,
        worker=worker,
        request=None,
        use_context_dispatch_request=True,
        required_secret_names=("github_token_ref",),
        required_scopes=("issues:write",),
        target_resource="repo-id-1",
        clock=lambda: now,
    )
    result = bridge(
        ExecutionAttemptContext(
            tenant_id="tenant-a",
            action_id="action-bridge",
            attempt_id="attempt-bridge",
            connector_id="github",
            operation_id="create_issue",
            effect_id="effect-bridge",
            idempotency_key="idempotency-bridge",
            request_hash=sha256_payload(request),
            readback_plan_id="readback-bridge",
            dispatch_request=request,
        )
    )
    assert result["status"] == "response_observed"
    assert result["readback_required"] is True
    assert len(calls) == 1

    with pytest.raises(ValueError, match="dispatch_request hash does not match request_hash"):
        bridge(
            ExecutionAttemptContext(
                tenant_id="tenant-a",
                action_id="action-bridge-tampered",
                attempt_id="attempt-bridge-tampered",
                connector_id="github",
                operation_id="create_issue",
                effect_id="effect-bridge-tampered",
                idempotency_key="idempotency-bridge-tampered",
                request_hash=sha256_payload(request),
                readback_plan_id="readback-bridge-tampered",
                dispatch_request={**request, "title": "tampered"},
            )
        )
    assert len(calls) == 1
