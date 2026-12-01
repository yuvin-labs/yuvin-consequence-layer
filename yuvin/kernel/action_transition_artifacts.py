"""Typed artifact resolution for the Phase 3 action transition service.

This module resolves caller-supplied artifact references into tenant-bound
artifact identities. It is deliberately storage-agnostic and does not decide
action state.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Protocol
from urllib.parse import urlparse

from yuvin.kernel.action_lifecycle import ArtifactRef, TransitionEvidence


SENSITIVE_REFERENCE_MARKERS: tuple[str, ...] = (
    "password",
    "passwd",
    "secret",
    "api_key",
    "apikey",
    "access_key",
    "token=",
    "bearer ",
    "basic ",
)


class ArtifactResolver(Protocol):
    def resolve_artifact(self, ref: ArtifactRef) -> ArtifactRef | None: ...


@dataclass(frozen=True)
class ResolvedTransitionEvidence:
    evidence: TransitionEvidence
    refs: tuple[ArtifactRef, ...]


class InMemoryArtifactResolver:
    """Small deterministic resolver for service contract tests."""

    def __init__(self, artifacts: Iterable[ArtifactRef] = ()) -> None:
        self._artifacts: dict[tuple[str, str, str], ArtifactRef] = {}
        for artifact in artifacts:
            self.add(artifact)

    def add(self, artifact: ArtifactRef) -> None:
        self._artifacts[_artifact_key(artifact)] = artifact

    def resolve_artifact(self, ref: ArtifactRef) -> ArtifactRef | None:
        return self._artifacts.get(_artifact_key(ref))


class SafeSelfResolvingArtifactResolver:
    """Resolver for kernel-generated typed artifacts.

    The transition pipeline still applies `artifact_reference_is_safe` and
    tenant/action binding validation after this resolver returns.
    """

    def add(self, artifact: ArtifactRef) -> None:
        if not artifact_reference_is_safe(artifact):
            raise ValueError("unsafe artifact reference")

    def resolve_artifact(self, ref: ArtifactRef) -> ArtifactRef | None:
        if not artifact_reference_is_safe(ref):
            return None
        return ref


@dataclass(frozen=True)
class DurableCompositeArtifactResolver:
    """Combine legacy lookup with one durable transaction-owning registry.

    Only the durable side may expose SQLite transaction capabilities.  This
    preserves ordinary legacy lookup without letting lifecycle materializers
    treat a fallback resolver as durable Passport backing.
    """

    durable: ArtifactResolver
    fallback: ArtifactResolver

    def add(self, artifact: ArtifactRef) -> None:
        add = getattr(self.durable, "add", None)
        if not callable(add):
            raise ValueError("durable artifact registry is not writable")
        add(artifact)

    def resolve_artifact(self, ref: ArtifactRef) -> ArtifactRef | None:
        resolved = self.durable.resolve_artifact(ref)
        if resolved is not None:
            return resolved
        return self.fallback.resolve_artifact(ref)

    def __getattr__(self, name: str):
        if name not in {
            "path",
            "transaction_domain_id",
            "register_artifact_on_connection",
        }:
            raise AttributeError(name)
        value = getattr(self.durable, name, None)
        if name == "path" and value is not None:
            return value
        if name == "transaction_domain_id" and value is not None:
            return value
        if name == "register_artifact_on_connection" and callable(value):
            return value
        raise AttributeError(name)


class TransactionMaterializingArtifactResolver:
    """Resolve only exact preimages staged for one atomic transition."""

    def __init__(
        self,
        delegate: ArtifactResolver,
        materializations: Iterable[tuple[ArtifactRef, Mapping[str, object]]],
    ) -> None:
        self._delegate = delegate
        self._prepared = {
            _artifact_key(ref): ref
            for ref, _payload in materializations
        }

    def resolve_artifact(self, ref: ArtifactRef) -> ArtifactRef | None:
        prepared = self._prepared.get(_artifact_key(ref))
        if prepared is not None:
            return prepared if prepared == ref else None
        return self._delegate.resolve_artifact(ref)


def _artifact_key(ref: ArtifactRef) -> tuple[str, str, str]:
    return (ref.tenant_id, ref.kind.value, ref.artifact_id)


def _value_has_url_credentials(value: str) -> bool:
    parsed = urlparse(value)
    return bool(parsed.scheme and parsed.netloc and (parsed.username or parsed.password))


def artifact_reference_is_safe(ref: ArtifactRef) -> bool:
    values = (
        ref.artifact_id,
        ref.source_system,
        ref.content_sha256,
        ref.subject_effect_id,
    )
    for value in values:
        lowered = str(value or "").strip().lower()
        if not lowered:
            continue
        if _value_has_url_credentials(lowered):
            return False
        if any(marker in lowered for marker in SENSITIVE_REFERENCE_MARKERS):
            return False
    return True


def validate_resolved_artifact_ref(
    ref: ArtifactRef,
    *,
    tenant_id: str,
    action_id: str,
) -> None:
    normalized_tenant = str(tenant_id or "").strip()
    normalized_action = str(action_id or "").strip()
    if ref.tenant_id != normalized_tenant:
        raise ValueError("artifact tenant does not match transition tenant")
    if ref.subject_action_id != normalized_action:
        raise ValueError("artifact subject action does not match transition action")
    if not artifact_reference_is_safe(ref):
        raise ValueError("unsafe artifact reference")


def resolve_transition_evidence(
    evidence: TransitionEvidence,
    *,
    resolver: ArtifactResolver,
    tenant_id: str,
    action_id: str,
) -> ResolvedTransitionEvidence:
    resolved_refs: list[ArtifactRef] = []
    for ref in evidence.refs:
        if not artifact_reference_is_safe(ref):
            raise ValueError("unsafe artifact reference")
        resolved = resolver.resolve_artifact(ref)
        if resolved is None:
            raise ValueError(f"unresolved artifact: {ref.artifact_id}")
        if resolved.kind != ref.kind or resolved.artifact_id != ref.artifact_id:
            raise ValueError("resolved artifact identity mismatch")
        validate_resolved_artifact_ref(resolved, tenant_id=tenant_id, action_id=action_id)
        resolved_refs.append(resolved)
    resolved_evidence = TransitionEvidence(
        refs=tuple(resolved_refs),
        expected_state_hash=evidence.expected_state_hash,
        observed_state_hash=evidence.observed_state_hash,
        operation_id=evidence.operation_id,
        commit_token=evidence.commit_token,
    )
    return ResolvedTransitionEvidence(evidence=resolved_evidence, refs=tuple(resolved_refs))


__all__ = [
    "ArtifactResolver",
    "DurableCompositeArtifactResolver",
    "InMemoryArtifactResolver",
    "ResolvedTransitionEvidence",
    "SENSITIVE_REFERENCE_MARKERS",
    "SafeSelfResolvingArtifactResolver",
    "TransactionMaterializingArtifactResolver",
    "artifact_reference_is_safe",
    "resolve_transition_evidence",
    "validate_resolved_artifact_ref",
]
