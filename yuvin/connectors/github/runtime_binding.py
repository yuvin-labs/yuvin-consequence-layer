"""Packaged canonical runtime binding for GitHub ``create_issue`` Action Packs.

This module is deliberately not the historical GitHub pilot.  It builds the
callables required by ``CanonicalActionRuntimeBinding`` from an exact active
bundle, ready connection, active qualification, credential broker and service
graph.  It does not own action state and it does not persist a second runtime
activation record.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
import time
from typing import Any

from yuvin.kernel.action_packs.runtime_factories import (
    ActionPackRuntimeFactoryContextV1,
    ActionPackRuntimeFactoryKeyV1,
)
from yuvin.kernel.action_closure_runtime import CompensationProgramV2
from yuvin.kernel.action_proposal_intake_contracts import (
    sha256_payload,
)
from yuvin.kernel.canonical_action_flow import (
    CanonicalActionFlowContext,
    CanonicalActionRuntimeBinding,
)
from yuvin.connectors.github.client import GitHubConnector, body_with_effect_marker
from yuvin.kernel.connector_provider_auth import (
    GitHubInstallationTokenMinter,
    mint_github_app_jwt,
)
from yuvin.kernel.connector_transport import (
    ConnectorNetworkPolicyV1,
    HardenedConnectorTransport,
)
from yuvin.kernel.readback import (
    ReadbackDecision,
    ReadbackPlan,
    evaluate_readback,
    source_bound_readback_metadata,
)
from yuvin.kernel.stable_identity import stable_id


GITHUB_CREATE_ISSUE_RUNTIME_SCHEMA_VERSION = (
    "yuvin.github_create_issue_runtime_factory.v1"
)
GITHUB_CREATE_ISSUE_IMPLEMENTATION_IDENTITY = {
    "connector": "github",
    "implementation": "github_repository_governance_adapter_v2",
}
GITHUB_CREATE_ISSUE_IMPLEMENTATION_HASH = sha256_payload(
    GITHUB_CREATE_ISSUE_IMPLEMENTATION_IDENTITY
)
GITHUB_CLOSE_ISSUE_RUNTIME_SCHEMA_VERSION = (
    "yuvin.github_close_issue_runtime_factory.v1"
)
GITHUB_CLOSE_ISSUE_IMPLEMENTATION_IDENTITY = {
    "connector": "github",
    "implementation": "github_repository_governance_adapter_v2",
}
GITHUB_CLOSE_ISSUE_IMPLEMENTATION_HASH = sha256_payload(
    GITHUB_CLOSE_ISSUE_IMPLEMENTATION_IDENTITY
)
_WORKER_ID = "github_create_issue_runtime"
_READER_WORKER_ID = "github_create_issue_source_reader"
_CLOSE_WORKER_ID = "github_close_issue_runtime"
_CLOSE_READER_WORKER_ID = "github_close_issue_source_reader"
_LEASE_SECONDS = 120
_DEFAULT_READBACK_MAX_ATTEMPTS = 8
_DEFAULT_READBACK_POLL_SECONDS = 2.0


def _text(value: object, field_name: str) -> str:
    text = str(value or "").strip()
    if not text:
        raise ValueError(f"github_create_issue_runtime.{field_name}_required")
    return text


def _mapping(value: object, field_name: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError(f"github_create_issue_runtime.{field_name}_mapping_required")
    return {str(key): item for key, item in value.items()}


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _graph_value(service_graph: object, name: str) -> Any:
    if isinstance(service_graph, Mapping):
        return service_graph.get(name)
    return getattr(service_graph, name, None)


def _connector_factory(service_graph: object):
    factory = _graph_value(service_graph, "github_connector_factory")
    if callable(factory):
        return factory

    def default_factory(*, token: str, repo: str) -> GitHubConnector:
        return GitHubConnector(token=token, repo=repo)

    return default_factory


def _int_graph_value(
    service_graph: object,
    name: str,
    *,
    default: int,
    minimum: int,
    maximum: int,
) -> int:
    raw = _graph_value(service_graph, name)
    try:
        value = default if raw is None or str(raw).strip() == "" else int(raw)
    except (TypeError, ValueError):
        value = default
    return min(max(value, minimum), maximum)


def _float_graph_value(
    service_graph: object,
    name: str,
    *,
    default: float,
    minimum: float,
    maximum: float,
) -> float:
    raw = _graph_value(service_graph, name)
    try:
        value = default if raw is None or str(raw).strip() == "" else float(raw)
    except (TypeError, ValueError):
        value = default
    return min(max(value, minimum), maximum)


def _installation_token_factory(service_graph: object):
    factory = _graph_value(service_graph, "github_installation_token_factory")
    if callable(factory):
        return factory

    def default_factory(
        *,
        app_id: str,
        installation_id: str,
        repository_id: str,
        private_key_pem: str,
        permissions: dict[str, str],
        now: datetime,
    ) -> str:
        app_jwt = mint_github_app_jwt(
            app_id=app_id,
            private_key_pem=private_key_pem.encode("utf-8"),
            now=now,
        )
        transport = HardenedConnectorTransport(
            policy=ConnectorNetworkPolicyV1(
                policy_id="github.create_issue.runtime.network.v1",
                allowed_hosts=("api.github.com",),
                max_request_bytes=1_048_576,
                max_response_bytes=4_194_304,
            )
        )
        credential = GitHubInstallationTokenMinter(transport=transport).mint(
            app_jwt=app_jwt,
            installation_id=installation_id,
            repository_ids=(repository_id,),
            permissions=permissions,
            now=now,
        )
        return credential.value

    return default_factory


def _github_permissions() -> dict[str, str]:
    return {"issues": "write", "metadata": "read"}


def _github_access_token(
    *,
    credentials: Mapping[str, str],
    repository_identity: Mapping[str, str],
    service_graph: object,
    now: datetime,
) -> str:
    token = str(credentials.get("github_token_ref") or "").strip()
    if token:
        return token
    private_key = _text(
        credentials.get("github_app_private_key_ref"),
        "github_app_private_key_ref",
    )
    return str(
        _installation_token_factory(service_graph)(
            app_id=_text(repository_identity.get("app_id"), "app_id"),
            installation_id=_text(
                repository_identity.get("installation_id"),
                "installation_id",
            ),
            repository_id=_text(repository_identity.get("repository_id"), "repository_id"),
            private_key_pem=private_key,
            permissions=_github_permissions(),
            now=now,
        )
    ).strip()


def _register_executor(service_graph: object, executor: Any) -> Any:
    registrar = getattr(service_graph, "register_governed_connector_executor", None)
    if callable(registrar):
        return registrar(executor)
    registry = _graph_value(service_graph, "governed_connector_executor_registry")
    register = getattr(registry, "register", None)
    if callable(register):
        return register(executor)
    return executor


def _register_compensation_program(
    *,
    service_graph: object,
    context: ActionPackRuntimeFactoryContextV1,
    repository_identity: Mapping[str, str],
) -> None:
    registry = _graph_value(service_graph, "compensation_program_registry")
    register = getattr(registry, "register", None)
    if not callable(register):
        return
    profile = context.qualification.profile
    reversibility_class = _text(
        getattr(profile, "reversibility_class", ""),
        "reversibility_class",
    )
    if reversibility_class == "irreversible":
        return
    program_id = _text(
        getattr(profile, "compensation_program_id", ""),
        "compensation_program_id",
    )
    compensation_action = "close_issue"
    manual_target = {
        "connector_id": "github",
        "parent_action_type": "create_issue",
        "repository_id": repository_identity["repository_id"],
        "repository_node_id": repository_identity["repository_node_id"],
        "connection_binding_hash": context.connection_binding.binding_hash,
    }
    manual_parameters = {
        "mode": "manual_compensation_required",
        "next_safe_step": "review_effect_token_and_close_in_github_if_required",
        "residual_obligation": str(
            getattr(context.action_contract, "residual_obligation", "") or ""
        ),
    }
    register(
        CompensationProgramV2(
            connector_id="github",
            parent_action_type="create_issue",
            program_id=program_id,
            reversibility_class=reversibility_class,
            child_connector_id="github",
            child_action_type=compensation_action or "manual_compensation_review",
            target_hash=sha256_payload(manual_target),
            parameters_hash=sha256_payload(manual_parameters),
            intent_fingerprint=sha256_payload(
                {
                    "program_id": program_id,
                    "connection_binding_hash": (
                        context.connection_binding.binding_hash
                    ),
                    "repository_id": repository_identity["repository_id"],
                    "compensation_action": (
                        compensation_action or "manual_compensation_review"
                    ),
                    "capability_mode": "manual",
                }
            ),
            scope_id=repository_identity["target_resource"],
            capability_mode="manual",
        )
    )


def _repository_identity(connection_binding: Any) -> dict[str, str]:
    discovered = _mapping(
        getattr(connection_binding, "discovered_identity", {}),
        "discovered_identity",
    )
    app_id = str(discovered.get("app_id") or "").strip()
    installation_id = str(discovered.get("installation_id") or "").strip()
    repository_id = _text(discovered.get("repository_id"), "repository_id")
    repository_full_name = _text(
        discovered.get("repository_full_name"),
        "repository_full_name",
    )
    repository_node_id = _text(
        discovered.get("repository_node_id"),
        "repository_node_id",
    )
    if "/" not in repository_full_name:
        raise ValueError("github_create_issue_runtime.repository_full_name_invalid")
    resources = tuple(str(item or "").strip() for item in connection_binding.allowed_resources)
    allowed_repository_resources = {repository_id, f"repository:{repository_id}"}
    if len(resources) != 1 or resources[0] not in allowed_repository_resources:
        raise ValueError("github_create_issue_runtime.repository_resource_scope_mismatch")
    return {
        "app_id": app_id,
        "installation_id": installation_id,
        "repository_id": repository_id,
        "target_resource": resources[0],
        "repository_full_name": repository_full_name,
        "repository_node_id": repository_node_id,
    }


def _dispatch_request(
    context: CanonicalActionFlowContext,
    *,
    repository_id: str,
) -> dict[str, str]:
    target = _mapping(context.descriptor.target, "target")
    parameters = _mapping(context.descriptor.parameters, "parameters")
    target_repository = _text(target.get("repository_id"), "target.repository_id")
    parameter_repository = _text(
        parameters.get("repository_id"),
        "parameters.repository_id",
    )
    if target_repository != repository_id or parameter_repository != repository_id:
        raise ValueError("github_create_issue_runtime.repository_binding_mismatch")
    title = _text(parameters.get("title"), "title")
    body = str(parameters.get("body") or "")
    if len(title) > 256:
        raise ValueError("github_create_issue_runtime.title_too_large")
    if len(body) > 65_536:
        raise ValueError("github_create_issue_runtime.body_too_large")
    return {
        "repository_id": repository_id,
        "title": title,
        "body": body,
        "effect_token": _text(context.effect_id, "effect_token"),
    }


def _semantic_lock(context: Any) -> str:
    descriptor = getattr(context, "descriptor", None)
    target = _mapping(getattr(descriptor, "target", {}), "target")
    parameters = _mapping(getattr(descriptor, "parameters", {}), "parameters")
    return stable_id(
        "github_create_issue_semantic_lock",
        {
            "connector_id": getattr(context, "connector_id", "github"),
            "action_type": getattr(context, "action_type", "create_issue"),
            "repository_id": _text(target.get("repository_id"), "target.repository_id"),
            "title": _text(parameters.get("title"), "title"),
        },
        n=32,
    )


def _evidence_acquirer(
    context: CanonicalActionFlowContext,
    *,
    connection_binding: Any,
    service_graph: object,
) -> tuple[str, ...]:
    acquirer = _graph_value(service_graph, "github_create_issue_evidence_acquirer")
    if acquirer is None:
        return ()
    acquire = getattr(acquirer, "acquire", None)
    if callable(acquire):
        values = acquire(context, connection_binding)
    elif callable(acquirer):
        values = acquirer(context, connection_binding)
    else:
        return ()
    return tuple(str(item or "").strip() for item in tuple(values or ()) if str(item or "").strip())


@dataclass
class _GitHubCreateIssueExecutor:
    context: ActionPackRuntimeFactoryContextV1
    repository_identity: Mapping[str, str]
    connector_factory: Any
    now: Any
    governed_dispatch_executor: bool = True

    def __call__(self, execution_context: Any) -> dict[str, Any]:
        request = _mapping(execution_context.dispatch_request, "dispatch_request")
        if request.get("repository_id") != self.repository_identity["repository_id"]:
            raise ValueError("github_create_issue_runtime.repository_binding_mismatch")
        lease = self.context.credential_broker.issue_lease(
            tenant_id=execution_context.tenant_id,
            connection_id=self.context.connection_binding.connection_id,
            connector_id=self.context.connection_binding.connector_id,
            connector_release_id=self.context.connection_binding.connector_release_id,
            deployment_id=f"environment:{self.context.environment_id}",
            worker_id=_WORKER_ID,
            action_id=execution_context.action_id,
            attempt_id=execution_context.attempt_id,
            required_secret_names=tuple(self.context.action_contract.secret_reference_fields),
            required_scopes=tuple(self.context.connection_binding.required_scopes),
            target_resource=self.repository_identity["target_resource"],
            ttl_seconds=_LEASE_SECONDS,
            now=self.now(),
        )
        credentials = lease.resolve_for_worker(
            worker_id=_WORKER_ID,
            action_id=execution_context.action_id,
            attempt_id=execution_context.attempt_id,
            now=self.now(),
        )
        token = _github_access_token(
            credentials=credentials,
            repository_identity=self.repository_identity,
            service_graph=self.context.service_graph,
            now=self.now(),
        )
        connector = self.connector_factory(
            token=token,
            repo=self.repository_identity["repository_full_name"],
        )
        existing = _find_by_effect(connector, str(request["effect_token"]))
        if len(existing) == 1:
            issue = existing[0]
            return {
                "execution_status": "accepted",
                "accepted_write": True,
                "reconciled_existing": True,
                "github_issue_number": int(getattr(issue, "number", 0) or 0),
            }
        if len(existing) > 1:
            raise ValueError("github_create_issue_runtime.effect_token_ambiguous")
        return dict(
            connector.create_issue(
                title=str(request["title"]),
                body=str(request["body"]),
                effect_token=str(request["effect_token"]),
            )
        )


def _find_by_effect(connector: Any, effect_token: str) -> list[Any]:
    search = getattr(connector, "search_issues_by_effect_token", None)
    if callable(search):
        return list(search(effect_token))
    read = getattr(connector, "read_issue_by_effect_token", None)
    if callable(read):
        observed = read(effect_token)
        return [observed] if bool(getattr(observed, "found", False)) else []
    raise ValueError("github_create_issue_runtime.source_reader_unavailable")


def _find_by_effect_with_bounded_wait(
    connector: Any,
    effect_token: str,
    *,
    max_attempts: int,
    poll_seconds: float,
) -> list[Any]:
    attempts = max(1, int(max_attempts))
    delay = max(0.0, float(poll_seconds))
    last: list[Any] = []
    for index in range(attempts):
        last = _find_by_effect(connector, effect_token)
        if last:
            return last
        if index + 1 < attempts and delay > 0:
            time.sleep(delay)
    return last


@dataclass
class _GitHubCreateIssueSourceReader:
    context: ActionPackRuntimeFactoryContextV1
    repository_identity: Mapping[str, str]
    connector_factory: Any
    now: Any

    def _request_identity(self, request: Any) -> dict[str, str]:
        descriptor_store = _graph_value(self.context.service_graph, "descriptor_store")
        get_descriptor = getattr(descriptor_store, "get_descriptor", None)
        if not callable(get_descriptor):
            raise ValueError("github_create_issue_runtime.descriptor_store_unavailable")
        descriptor = get_descriptor(request.tenant_id, request.action_id)
        if descriptor is None:
            raise ValueError("github_create_issue_runtime.descriptor_unavailable")
        target = _mapping(getattr(descriptor, "target", {}), "target")
        parameters = _mapping(getattr(descriptor, "parameters", {}), "parameters")
        repository_id = _text(target.get("repository_id"), "target.repository_id")
        parameter_repository = _text(
            parameters.get("repository_id"), "parameters.repository_id"
        )
        if repository_id != self.repository_identity["repository_id"] or parameter_repository != repository_id:
            raise ValueError("github_create_issue_runtime.repository_binding_mismatch")
        title = _text(parameters.get("title"), "title")
        body = str(parameters.get("body") or "")
        if len(title) > 256:
            raise ValueError("github_create_issue_runtime.title_too_large")
        if len(body) > 65_536:
            raise ValueError("github_create_issue_runtime.body_too_large")
        dispatch_request = {
            "repository_id": repository_id,
            "title": title,
            "body": body,
            "effect_token": _text(request.effect_id, "effect_token"),
        }
        if sha256_payload(dispatch_request) != str(request.request_hash or ""):
            raise ValueError("github_create_issue_runtime.request_hash_mismatch")
        return {
            "repository_id": repository_id,
            "title": title,
            "body": body,
            "effect_token": dispatch_request["effect_token"],
        }

    def __call__(self, request: Any) -> ReadbackDecision:
        identity = self._request_identity(request)
        lease = self.context.credential_broker.issue_lease(
            tenant_id=request.tenant_id,
            connection_id=self.context.connection_binding.connection_id,
            connector_id=self.context.connection_binding.connector_id,
            connector_release_id=self.context.connection_binding.connector_release_id,
            deployment_id=f"environment:{self.context.environment_id}",
            worker_id=_READER_WORKER_ID,
            action_id=request.action_id,
            attempt_id=request.attempt_id,
            required_secret_names=tuple(self.context.action_contract.secret_reference_fields),
            required_scopes=tuple(self.context.connection_binding.required_scopes),
            target_resource=self.repository_identity["target_resource"],
            ttl_seconds=_LEASE_SECONDS,
            now=self.now(),
        )
        credentials = lease.resolve_for_worker(
            worker_id=_READER_WORKER_ID,
            action_id=request.action_id,
            attempt_id=request.attempt_id,
            now=self.now(),
        )
        token = _github_access_token(
            credentials=credentials,
            repository_identity=self.repository_identity,
            service_graph=self.context.service_graph,
            now=self.now(),
        )
        connector = self.connector_factory(
            token=token,
            repo=self.repository_identity["repository_full_name"],
        )
        matches = _find_by_effect_with_bounded_wait(
            connector,
            request.effect_id,
            max_attempts=_int_graph_value(
                self.context.service_graph,
                "github_create_issue_readback_max_attempts",
                default=_DEFAULT_READBACK_MAX_ATTEMPTS,
                minimum=1,
                maximum=30,
            ),
            poll_seconds=_float_graph_value(
                self.context.service_graph,
                "github_create_issue_readback_poll_seconds",
                default=_DEFAULT_READBACK_POLL_SECONDS,
                minimum=0.0,
                maximum=10.0,
            ),
        )
        plan = ReadbackPlan(
            plan_id=request.readback_plan_id,
            contract_id=f"github.create_issue:{self.context.connection_binding.binding_hash}",
            source_system="github",
            expected_commit_token=request.commit_token,
            expected_state={
                "state": "open",
                "effect_token": request.effect_id,
                "title": identity["title"],
                "body": body_with_effect_marker(identity["body"], request.effect_id),
            },
        )
        if len(matches) != 1:
            if not matches:
                return evaluate_readback(
                    plan,
                    accepted_write=True,
                    observed_commit_token="",
                    observed_state={
                        "state": "missing",
                        "effect_token": request.effect_id,
                    },
                    metadata=source_bound_readback_metadata(
                        action_id=request.action_id,
                        effect_id=request.effect_id,
                        operation_id=request.operation_id,
                        commit_token=request.commit_token,
                        readback_plan_id=request.readback_plan_id,
                        source_system=request.source_system,
                    ),
                )
            return ReadbackDecision(
                decision_id=stable_id(
                    "github_create_issue_readback_ambiguous",
                    {
                        "action_id": request.action_id,
                        "effect_id": request.effect_id,
                        "match_count": len(matches),
                    },
                    n=18,
                ),
                plan_id=request.readback_plan_id,
                contract_id=plan.contract_id,
                source_system="github",
                observed=True,
                commit_token_observed=False,
                state={
                    "state": "ambiguous",
                    "effect_token": request.effect_id,
                    "match_count": len(matches),
                },
                consistency_status="diverged",
                verification_status="needs_compensation",
                reason="multiple_github_issues_for_effect_token",
                needs_compensation=True,
                metadata=source_bound_readback_metadata(
                    action_id=request.action_id,
                    effect_id=request.effect_id,
                    operation_id=request.operation_id,
                    commit_token=request.commit_token,
                    readback_plan_id=request.readback_plan_id,
                    source_system=request.source_system,
                ),
            )
        observed = matches[0]
        observed_effect = str(getattr(observed, "effect_token", "") or "")
        state = str(getattr(observed, "state", "") or "")
        raw = getattr(observed, "raw", {})
        observed_title = str(raw.get("title") or "") if isinstance(raw, Mapping) else ""
        observed_body = str(raw.get("body") or "") if isinstance(raw, Mapping) else ""
        return evaluate_readback(
            plan,
            accepted_write=True,
            observed_commit_token=(
                request.commit_token
                if observed_effect == request.effect_id and state == "open"
                else ""
            ),
            observed_state={
                "state": state,
                "effect_token": observed_effect,
                "title": observed_title,
                "body": observed_body,
                "github_issue_number": int(getattr(observed, "number", 0) or 0),
                "github_issue_id": str(getattr(observed, "id", "") or ""),
                "github_node_id": str(getattr(observed, "node_id", "") or ""),
            },
            metadata=source_bound_readback_metadata(
                action_id=request.action_id,
                effect_id=request.effect_id,
                operation_id=request.operation_id,
                commit_token=request.commit_token,
                readback_plan_id=request.readback_plan_id,
                source_system=request.source_system,
                metadata={
                    "repository_id": self.repository_identity["repository_id"],
                    "repository_node_id": self.repository_identity["repository_node_id"],
                    "repository_full_name": self.repository_identity["repository_full_name"],
                },
            ),
        )


def _issue_number(value: object, field_name: str) -> int:
    text = _text(value, field_name)
    try:
        number = int(text)
    except (TypeError, ValueError) as exc:
        raise ValueError(
            f"github_close_issue_runtime.{field_name}_invalid"
        ) from exc
    if number < 1 or str(number) != text:
        raise ValueError(f"github_close_issue_runtime.{field_name}_invalid")
    return number


def _close_issue_request(
    descriptor: Any,
    *,
    repository_id: str,
    effect_token: str,
) -> dict[str, str]:
    target = _mapping(getattr(descriptor, "target", {}), "target")
    parameters = _mapping(
        getattr(descriptor, "parameters", {}),
        "parameters",
    )
    target_repository = _text(target.get("repository_id"), "target.repository_id")
    parameter_repository = _text(
        parameters.get("repository_id"),
        "parameters.repository_id",
    )
    if (
        target_repository != repository_id
        or parameter_repository != repository_id
    ):
        raise ValueError("github_close_issue_runtime.repository_binding_mismatch")
    target_number = _issue_number(
        target.get("issue_number"),
        "target.issue_number",
    )
    parameter_number = _issue_number(
        parameters.get("issue_number"),
        "parameters.issue_number",
    )
    target_node = _text(target.get("issue_node_id"), "target.issue_node_id")
    parameter_node = _text(
        parameters.get("issue_node_id"),
        "parameters.issue_node_id",
    )
    if target_number != parameter_number or target_node != parameter_node:
        raise ValueError("github_close_issue_runtime.issue_identity_mismatch")
    closure_reason = _text(
        parameters.get("closure_reason"),
        "parameters.closure_reason",
    )
    if closure_reason not in {"completed", "not_planned"}:
        raise ValueError("github_close_issue_runtime.closure_reason_invalid")
    return {
        "repository_id": repository_id,
        "issue_number": str(target_number),
        "issue_node_id": target_node,
        "closure_reason": closure_reason,
        "effect_token": _text(effect_token, "effect_token"),
    }


def _close_dispatch_request(
    context: CanonicalActionFlowContext,
    *,
    repository_id: str,
) -> dict[str, str]:
    return _close_issue_request(
        context.descriptor,
        repository_id=repository_id,
        effect_token=context.effect_id,
    )


def _close_semantic_lock(context: Any) -> str:
    descriptor = getattr(context, "descriptor", None)
    target = _mapping(getattr(descriptor, "target", {}), "target")
    return stable_id(
        "github_close_issue_semantic_lock",
        {
            "connector_id": getattr(context, "connector_id", "github"),
            "action_type": getattr(context, "action_type", "close_issue"),
            "repository_id": _text(
                target.get("repository_id"),
                "target.repository_id",
            ),
            "issue_number": str(
                _issue_number(
                    target.get("issue_number"),
                    "target.issue_number",
                )
            ),
            "issue_node_id": _text(
                target.get("issue_node_id"),
                "target.issue_node_id",
            ),
        },
        n=32,
    )


def _close_evidence_acquirer(
    context: CanonicalActionFlowContext,
    *,
    connection_binding: Any,
    service_graph: object,
) -> tuple[str, ...]:
    acquirer = _graph_value(service_graph, "github_close_issue_evidence_acquirer")
    if acquirer is None:
        return ()
    acquire = getattr(acquirer, "acquire", None)
    if callable(acquire):
        values = acquire(context, connection_binding)
    elif callable(acquirer):
        values = acquirer(context, connection_binding)
    else:
        return ()
    return tuple(
        str(item or "").strip()
        for item in tuple(values or ())
        if str(item or "").strip()
    )


@dataclass
class _GitHubCloseIssueExecutor:
    context: ActionPackRuntimeFactoryContextV1
    repository_identity: Mapping[str, str]
    connector_factory: Any
    now: Any
    governed_dispatch_executor: bool = True

    def __call__(self, execution_context: Any) -> dict[str, Any]:
        request = _mapping(execution_context.dispatch_request, "dispatch_request")
        if request.get("repository_id") != self.repository_identity["repository_id"]:
            raise ValueError("github_close_issue_runtime.repository_binding_mismatch")
        issue_number = _issue_number(request.get("issue_number"), "issue_number")
        issue_node_id = _text(request.get("issue_node_id"), "issue_node_id")
        lease = self.context.credential_broker.issue_lease(
            tenant_id=execution_context.tenant_id,
            connection_id=self.context.connection_binding.connection_id,
            connector_id=self.context.connection_binding.connector_id,
            connector_release_id=self.context.connection_binding.connector_release_id,
            deployment_id=f"environment:{self.context.environment_id}",
            worker_id=_CLOSE_WORKER_ID,
            action_id=execution_context.action_id,
            attempt_id=execution_context.attempt_id,
            required_secret_names=tuple(
                self.context.action_contract.secret_reference_fields
            ),
            required_scopes=tuple(self.context.connection_binding.required_scopes),
            target_resource=self.repository_identity["target_resource"],
            ttl_seconds=_LEASE_SECONDS,
            now=self.now(),
        )
        credentials = lease.resolve_for_worker(
            worker_id=_CLOSE_WORKER_ID,
            action_id=execution_context.action_id,
            attempt_id=execution_context.attempt_id,
            now=self.now(),
        )
        token = _github_access_token(
            credentials=credentials,
            repository_identity=self.repository_identity,
            service_graph=self.context.service_graph,
            now=self.now(),
        )
        connector = self.connector_factory(
            token=token,
            repo=self.repository_identity["repository_full_name"],
        )
        observed = connector.read_issue(issue_number)
        if bool(getattr(observed, "found", False)):
            if str(getattr(observed, "node_id", "") or "") != issue_node_id:
                raise ValueError("github_close_issue_runtime.issue_node_identity_mismatch")
            if str(getattr(observed, "state", "") or "") == "closed":
                raw = getattr(observed, "raw", {})
                state_reason = (
                    str(raw.get("state_reason") or "")
                    if isinstance(raw, Mapping)
                    else ""
                )
                if state_reason != request["closure_reason"]:
                    raise ValueError("github_close_issue_runtime.closure_reason_mismatch")
                return {
                    "execution_status": "accepted",
                    "accepted_write": True,
                    "reconciled_existing": True,
                    "github_issue_number": issue_number,
                    "github_node_id": issue_node_id,
                    "state": "closed",
                    "state_reason": state_reason,
                }
        return dict(
            connector.close_issue(
                issue_number,
                expected_node_id=issue_node_id,
                closure_reason=str(request["closure_reason"]),
            )
        )


@dataclass
class _GitHubCloseIssueSourceReader:
    context: ActionPackRuntimeFactoryContextV1
    repository_identity: Mapping[str, str]
    connector_factory: Any
    now: Any

    def _request_identity(self, request: Any) -> dict[str, str]:
        descriptor_store = _graph_value(
            self.context.service_graph,
            "descriptor_store",
        )
        get_descriptor = getattr(descriptor_store, "get_descriptor", None)
        if not callable(get_descriptor):
            raise ValueError("github_close_issue_runtime.descriptor_store_unavailable")
        descriptor = get_descriptor(request.tenant_id, request.action_id)
        if descriptor is None:
            raise ValueError("github_close_issue_runtime.descriptor_unavailable")
        dispatch_request = _close_issue_request(
            descriptor,
            repository_id=self.repository_identity["repository_id"],
            effect_token=request.effect_id,
        )
        if sha256_payload(dispatch_request) != request.request_hash:
            raise ValueError("github_close_issue_runtime.request_hash_mismatch")
        return dispatch_request

    def __call__(self, request: Any) -> ReadbackDecision:
        identity = self._request_identity(request)
        issue_number = _issue_number(identity["issue_number"], "issue_number")
        issue_node_id = identity["issue_node_id"]
        lease = self.context.credential_broker.issue_lease(
            tenant_id=request.tenant_id,
            connection_id=self.context.connection_binding.connection_id,
            connector_id=self.context.connection_binding.connector_id,
            connector_release_id=self.context.connection_binding.connector_release_id,
            deployment_id=f"environment:{self.context.environment_id}",
            worker_id=_CLOSE_READER_WORKER_ID,
            action_id=request.action_id,
            attempt_id=request.attempt_id,
            required_secret_names=tuple(
                self.context.action_contract.secret_reference_fields
            ),
            required_scopes=tuple(self.context.connection_binding.required_scopes),
            target_resource=self.repository_identity["target_resource"],
            ttl_seconds=_LEASE_SECONDS,
            now=self.now(),
        )
        credentials = lease.resolve_for_worker(
            worker_id=_CLOSE_READER_WORKER_ID,
            action_id=request.action_id,
            attempt_id=request.attempt_id,
            now=self.now(),
        )
        token = _github_access_token(
            credentials=credentials,
            repository_identity=self.repository_identity,
            service_graph=self.context.service_graph,
            now=self.now(),
        )
        connector = self.connector_factory(
            token=token,
            repo=self.repository_identity["repository_full_name"],
        )
        attempts = _int_graph_value(
            self.context.service_graph,
            "github_close_issue_readback_max_attempts",
            default=_DEFAULT_READBACK_MAX_ATTEMPTS,
            minimum=1,
            maximum=30,
        )
        poll_seconds = _float_graph_value(
            self.context.service_graph,
            "github_close_issue_readback_poll_seconds",
            default=_DEFAULT_READBACK_POLL_SECONDS,
            minimum=0.0,
            maximum=10.0,
        )
        observed = None
        for index in range(attempts):
            observed = connector.read_issue(issue_number)
            if bool(getattr(observed, "found", False)) and (
                str(getattr(observed, "node_id", "") or "") != issue_node_id
                or str(getattr(observed, "state", "") or "") == "closed"
            ):
                break
            if index + 1 < attempts and poll_seconds > 0:
                time.sleep(poll_seconds)
        found = bool(getattr(observed, "found", False))
        observed_number = int(getattr(observed, "number", 0) or 0)
        observed_node = str(getattr(observed, "node_id", "") or "")
        observed_state = str(getattr(observed, "state", "") or "")
        raw = getattr(observed, "raw", {})
        state_reason = (
            str(raw.get("state_reason") or "")
            if isinstance(raw, Mapping)
            else ""
        )
        exact_identity = (
            found
            and observed_number == issue_number
            and observed_node == issue_node_id
        )
        plan = ReadbackPlan(
            plan_id=request.readback_plan_id,
            contract_id=(
                "github.close_issue:"
                f"{self.context.connection_binding.binding_hash}"
            ),
            source_system="github",
            expected_commit_token=request.commit_token,
            expected_state={
                "state": "closed",
                "issue_number": str(issue_number),
                "issue_node_id": issue_node_id,
                "state_reason": identity["closure_reason"],
            },
        )
        return evaluate_readback(
            plan,
            accepted_write=True,
            observed_commit_token=(request.commit_token if exact_identity else ""),
            observed_state={
                "state": observed_state if found else "missing",
                "state_reason": state_reason,
                "issue_number": str(observed_number or issue_number),
                "issue_node_id": observed_node,
            },
            metadata=source_bound_readback_metadata(
                action_id=request.action_id,
                effect_id=request.effect_id,
                operation_id=request.operation_id,
                commit_token=request.commit_token,
                readback_plan_id=request.readback_plan_id,
                source_system=request.source_system,
                metadata={
                    "repository_id": self.repository_identity["repository_id"],
                    "repository_node_id": self.repository_identity[
                        "repository_node_id"
                    ],
                    "repository_full_name": self.repository_identity[
                        "repository_full_name"
                    ],
                },
            ),
        )


@dataclass(frozen=True)
class GitHubCloseIssueRuntimeFactoryV1:
    key: ActionPackRuntimeFactoryKeyV1
    now: Any = _now_utc
    schema_version: str = GITHUB_CLOSE_ISSUE_RUNTIME_SCHEMA_VERSION

    def build(
        self,
        context: ActionPackRuntimeFactoryContextV1,
    ) -> CanonicalActionRuntimeBinding:
        if context.bundle.connector_id != "github":
            raise ValueError("github_close_issue_runtime.connector_mismatch")
        if context.action_contract.action_type != "close_issue":
            raise ValueError("github_close_issue_runtime.action_mismatch")
        if (
            context.action_contract.connector_implementation_hash
            != self.key.implementation_build_hash
        ):
            raise ValueError("github_close_issue_runtime.implementation_hash_mismatch")
        repository = _repository_identity(context.connection_binding)
        connector_factory = _connector_factory(context.service_graph)
        executor = _GitHubCloseIssueExecutor(
            context=context,
            repository_identity=repository,
            connector_factory=connector_factory,
            now=self.now,
        )
        _register_executor(context.service_graph, executor)
        source_reader = _GitHubCloseIssueSourceReader(
            context=context,
            repository_identity=repository,
            connector_factory=connector_factory,
            now=self.now,
        )
        return CanonicalActionRuntimeBinding(
            tenant_id=context.tenant_id,
            connector_id="github",
            action_type="close_issue",
            source_system="github",
            reader_release_id=(
                context.qualification.profile.source_reader_release_id
            ),
            evidence_acquirer=lambda flow_context: _close_evidence_acquirer(
                flow_context,
                connection_binding=context.connection_binding,
                service_graph=context.service_graph,
            ),
            executor=executor,
            source_reader=source_reader,
            dispatch_request_builder=lambda flow_context: _close_dispatch_request(
                flow_context,
                repository_id=repository["repository_id"],
            ),
            operation_id="close_issue",
            semantic_lock_factory=_close_semantic_lock,
        )


@dataclass(frozen=True)
class GitHubCreateIssueRuntimeFactoryV1:
    key: ActionPackRuntimeFactoryKeyV1
    now: Any = _now_utc
    schema_version: str = GITHUB_CREATE_ISSUE_RUNTIME_SCHEMA_VERSION

    def build(
        self,
        context: ActionPackRuntimeFactoryContextV1,
    ) -> CanonicalActionRuntimeBinding:
        if context.bundle.connector_id != "github":
            raise ValueError("github_create_issue_runtime.connector_mismatch")
        if context.action_contract.action_type != "create_issue":
            raise ValueError("github_create_issue_runtime.action_mismatch")
        if context.action_contract.connector_implementation_hash != self.key.implementation_build_hash:
            raise ValueError("github_create_issue_runtime.implementation_hash_mismatch")
        repository = _repository_identity(context.connection_binding)
        connector_factory = _connector_factory(context.service_graph)
        executor = _GitHubCreateIssueExecutor(
            context=context,
            repository_identity=repository,
            connector_factory=connector_factory,
            now=self.now,
        )
        _register_executor(context.service_graph, executor)
        _register_compensation_program(
            service_graph=context.service_graph,
            context=context,
            repository_identity=repository,
        )
        source_reader = _GitHubCreateIssueSourceReader(
            context=context,
            repository_identity=repository,
            connector_factory=connector_factory,
            now=self.now,
        )
        return CanonicalActionRuntimeBinding(
            tenant_id=context.tenant_id,
            connector_id="github",
            action_type="create_issue",
            source_system="github",
            reader_release_id=context.qualification.profile.source_reader_release_id,
            evidence_acquirer=lambda flow_context: _evidence_acquirer(
                flow_context,
                connection_binding=context.connection_binding,
                service_graph=context.service_graph,
            ),
            executor=executor,
            source_reader=source_reader,
            dispatch_request_builder=lambda flow_context: _dispatch_request(
                flow_context,
                repository_id=repository["repository_id"],
            ),
            operation_id="create_issue",
            semantic_lock_factory=_semantic_lock,
        )


def github_create_issue_runtime_factory() -> GitHubCreateIssueRuntimeFactoryV1:
    return GitHubCreateIssueRuntimeFactoryV1(
        key=ActionPackRuntimeFactoryKeyV1(
            connector_id="github",
            action_type="create_issue",
            implementation_build_hash=GITHUB_CREATE_ISSUE_IMPLEMENTATION_HASH,
        )
    )


def github_close_issue_runtime_factory() -> GitHubCloseIssueRuntimeFactoryV1:
    return GitHubCloseIssueRuntimeFactoryV1(
        key=ActionPackRuntimeFactoryKeyV1(
            connector_id="github",
            action_type="close_issue",
            implementation_build_hash=GITHUB_CLOSE_ISSUE_IMPLEMENTATION_HASH,
        )
    )


__all__ = [
    "GITHUB_CLOSE_ISSUE_IMPLEMENTATION_HASH",
    "GITHUB_CLOSE_ISSUE_IMPLEMENTATION_IDENTITY",
    "GITHUB_CLOSE_ISSUE_RUNTIME_SCHEMA_VERSION",
    "GITHUB_CREATE_ISSUE_IMPLEMENTATION_HASH",
    "GITHUB_CREATE_ISSUE_IMPLEMENTATION_IDENTITY",
    "GITHUB_CREATE_ISSUE_RUNTIME_SCHEMA_VERSION",
    "GitHubCloseIssueRuntimeFactoryV1",
    "GitHubCreateIssueRuntimeFactoryV1",
    "github_close_issue_runtime_factory",
    "github_create_issue_runtime_factory",
]
