from __future__ import annotations

from dataclasses import dataclass

import pytest


def _binding():
    from yuvin.kernel.canonical_action_flow import (
        CanonicalActionRuntimeBinding,
    )

    def evidence_acquirer(_context):
        return ()

    def executor(_context):
        return {"accepted": True}

    def source_reader(_context):
        return {"observed": True}

    return CanonicalActionRuntimeBinding(
        tenant_id="tenant-1",
        connector_id="github",
        action_type="create_issue",
        source_system="github",
        reader_release_id="github-runtime@1",
        evidence_acquirer=evidence_acquirer,
        executor=executor,
        source_reader=source_reader,
    )


@dataclass(frozen=True)
class _Factory:
    key: object
    secret: str = "sk_test_must_not_escape"

    def build(self, _context):
        return _binding()


def test_runtime_factory_registry_resolves_only_exact_registered_identity():
    from yuvin.kernel.action_packs.runtime_factories import (
        ActionPackRuntimeFactoryKeyV1,
        InMemoryActionPackRuntimeFactoryRegistry,
    )

    key = ActionPackRuntimeFactoryKeyV1(
        connector_id="github",
        action_type="create_issue",
        implementation_build_hash="sha256:" + "1" * 64,
    )
    factory = _Factory(key=key)
    registry = InMemoryActionPackRuntimeFactoryRegistry()

    assert registry.register(factory) is factory
    assert (
        registry.resolve_required(
            connector_id="github",
            action_type="create_issue",
            implementation_build_hash="sha256:" + "1" * 64,
        )
        is factory
    )

    with pytest.raises(ValueError, match="runtime_factory_unavailable"):
        registry.resolve_required(
            connector_id="github",
            action_type="close_issue",
            implementation_build_hash="sha256:" + "1" * 64,
        )

    with pytest.raises(ValueError, match="runtime_factory_unavailable"):
        registry.resolve_required(
            connector_id="github",
            action_type="create_issue",
            implementation_build_hash="sha256:" + "2" * 64,
        )


def test_runtime_factory_registry_rejects_duplicate_identity_drift():
    from yuvin.kernel.action_packs.runtime_factories import (
        ActionPackRuntimeFactoryKeyV1,
        InMemoryActionPackRuntimeFactoryRegistry,
    )

    key = ActionPackRuntimeFactoryKeyV1(
        connector_id="stripe",
        action_type="issue_refund",
        implementation_build_hash="sha256:" + "3" * 64,
    )
    registry = InMemoryActionPackRuntimeFactoryRegistry()
    factory = _Factory(key=key)
    registry.register(factory)
    assert registry.register(factory) is factory

    with pytest.raises(ValueError, match="runtime_factory_identity_drift"):
        registry.register(_Factory(key=key))


def test_runtime_factory_registry_has_no_connector_or_tenant_wildcards():
    from yuvin.kernel.action_packs.runtime_factories import (
        ActionPackRuntimeFactoryKeyV1,
        InMemoryActionPackRuntimeFactoryRegistry,
    )

    registry = InMemoryActionPackRuntimeFactoryRegistry()
    registry.register(
        _Factory(
            key=ActionPackRuntimeFactoryKeyV1(
                connector_id="github",
                action_type="create_issue",
                implementation_build_hash="sha256:" + "4" * 64,
            )
        )
    )

    for connector_id, action_type, implementation_hash, reason in (
        ("*", "create_issue", "sha256:" + "4" * 64, "wildcard_forbidden"),
        ("github", "*", "sha256:" + "4" * 64, "wildcard_forbidden"),
        ("github", "create_issue", "*", "wildcard_forbidden"),
        (
            "tenant-1:github",
            "create_issue",
            "sha256:" + "4" * 64,
            "runtime_factory_unavailable",
        ),
    ):
        with pytest.raises(ValueError, match=reason):
            registry.resolve_required(
                connector_id=connector_id,
                action_type=action_type,
                implementation_build_hash=implementation_hash,
            )


def test_runtime_factory_status_projection_is_secret_safe_and_key_only():
    from yuvin.kernel.action_packs.runtime_factories import (
        ActionPackRuntimeFactoryKeyV1,
        InMemoryActionPackRuntimeFactoryRegistry,
    )

    key = ActionPackRuntimeFactoryKeyV1(
        connector_id="github",
        action_type="create_issue",
        implementation_build_hash="sha256:" + "5" * 64,
    )
    registry = InMemoryActionPackRuntimeFactoryRegistry()
    registry.register(_Factory(key=key))

    projection = registry.factories()

    assert projection == (key,)
    rendered = repr(projection) + str([item.to_dict() for item in projection])
    assert "sk_test" not in rendered
    assert "secret" not in rendered.lower()


def test_runtime_factory_context_builds_a_canonical_runtime_binding():
    from yuvin.kernel.action_packs.runtime_factories import (
        ActionPackRuntimeFactoryContextV1,
        ActionPackRuntimeFactoryKeyV1,
    )
    from yuvin.kernel.canonical_action_flow import (
        CanonicalActionRuntimeBinding,
    )

    factory = _Factory(
        key=ActionPackRuntimeFactoryKeyV1(
            connector_id="github",
            action_type="create_issue",
            implementation_build_hash="sha256:" + "6" * 64,
        )
    )
    context = ActionPackRuntimeFactoryContextV1(
        tenant_id="tenant-1",
        environment_id="sandbox",
        bundle=object(),
        action_contract=object(),
        connection_binding=object(),
        qualification=object(),
        credential_broker=object(),
        service_graph=object(),
    )

    assert isinstance(factory.build(context), CanonicalActionRuntimeBinding)
