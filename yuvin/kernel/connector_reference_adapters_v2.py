"""GitHub issue and Stripe refund Connector Platform v2 reference adapters.

Mutation responses are observations only. Independent read methods emit
source-bound observations that still require trusted receipt admission and the
canonical readback transition service before an action may become VERIFIED.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Mapping
from urllib.parse import quote, urlencode

from yuvin.kernel.action_proposal_intake_contracts import (
    sha256_payload,
)
from yuvin.kernel.connector_transport import (
    HardenedConnectorTransport,
    HardenedHttpRequestV1,
)


PROVIDER_MUTATION_OBSERVATION_SCHEMA_VERSION = (
    "yuvin.provider_mutation_observation.v1"
)
SOURCE_READ_OBSERVATION_SCHEMA_VERSION = "yuvin.source_read_observation.v2"
_REPO_PART = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
_STRIPE_ID = re.compile(r"^[A-Za-z0-9_]{3,255}$")
_GITHUB_CLOSURE_REASONS = frozenset({"completed", "not_planned"})
_STRIPE_REASONS = frozenset(
    {"duplicate", "fraudulent", "requested_by_customer"}
)


def _required(value: Any, label: str) -> str:
    text = str(value or "").strip()
    if not text:
        raise ValueError(f"connector_adapter.{label}_required")
    return text


def _json_mapping(body: bytes, label: str) -> dict[str, Any]:
    try:
        value = json.loads(body.decode("utf-8"))
    except Exception as exc:
        raise ValueError(f"connector_adapter.{label}_json_invalid") from exc
    if not isinstance(value, Mapping):
        raise ValueError(f"connector_adapter.{label}_mapping_required")
    return dict(value)


def _credential(credentials: Mapping[str, str], name: str) -> str:
    if not isinstance(credentials, Mapping):
        raise ValueError("connector_adapter.credentials_mapping_required")
    return _required(credentials.get(name), f"credential.{name}")


@dataclass(frozen=True)
class ProviderMutationObservationV1:
    connector_id: str
    action_type: str
    provider_handle: str
    request_hash: str
    response_hash: str
    status: str = "response_observed"
    effect_may_have_occurred: bool = True
    verified: bool = False
    schema_version: str = PROVIDER_MUTATION_OBSERVATION_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "connector_id": self.connector_id,
            "action_type": self.action_type,
            "provider_handle": self.provider_handle,
            "request_hash": self.request_hash,
            "response_hash": self.response_hash,
            "status": self.status,
            "effect_may_have_occurred": self.effect_may_have_occurred,
            "verified": False,
            "schema_version": self.schema_version,
        }


@dataclass(frozen=True)
class SourceReadObservationV2:
    connector_id: str
    source_system: str
    operation: str
    source_identity: Mapping[str, str]
    observed_state: str
    payload_hash: str
    source_bound: bool = True
    verified: bool = False
    schema_version: str = SOURCE_READ_OBSERVATION_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "connector_id": self.connector_id,
            "source_system": self.source_system,
            "operation": self.operation,
            "source_identity": dict(self.source_identity),
            "observed_state": self.observed_state,
            "payload_hash": self.payload_hash,
            "source_bound": self.source_bound,
            "verified": False,
            "schema_version": self.schema_version,
        }


class _GitHubIssueEffectPort:
    def __init__(
        self,
        *,
        transport: HardenedConnectorTransport,
        repository_id: str,
        repository_full_name: str,
    ) -> None:
        self.transport = transport
        self.repository_id = _required(repository_id, "repository_id")
        parts = str(repository_full_name or "").split("/")
        if len(parts) != 2 or not all(_REPO_PART.fullmatch(item) for item in parts):
            raise ValueError("connector_adapter.repository_full_name_invalid")
        self.owner, self.repository = parts
        self.repository_full_name = f"{self.owner}/{self.repository}"
        self.repository_url = (
            f"https://api.github.com/repos/{self.owner}/{self.repository}"
        )

    def create_issue(
        self,
        request: Mapping[str, Any],
        credentials: Mapping[str, str],
    ) -> ProviderMutationObservationV1:
        if str(request.get("repository_id") or "") != self.repository_id:
            raise ValueError("connector_adapter.repository_binding_mismatch")
        title = _required(request.get("title"), "github.title")
        body_text = str(request.get("body") or "")
        if len(title) > 256 or len(body_text) > 65_536:
            raise ValueError("connector_adapter.github_request_too_large")
        token = _credential(credentials, "github_token_ref")
        provider_request = {
            "repository_id": self.repository_id,
            "title": title,
            "body": body_text,
        }
        response = self.transport.send(
            HardenedHttpRequestV1(
                method="POST",
                url=f"{self.repository_url}/issues",
                headers={
                    "Accept": "application/vnd.github+json",
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/json",
                    "User-Agent": "yuvin-connector-worker/2",
                    "X-GitHub-Api-Version": "2022-11-28",
                },
                body=json.dumps(
                    {"title": title, "body": body_text},
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8"),
            )
        )
        if response.status_code != 201:
            raise ValueError("connector_adapter.github_create_issue_rejected")
        payload = _json_mapping(response.body, "github_create_issue")
        number = _required(payload.get("number"), "github.issue_number")
        _required(payload.get("node_id"), "github.issue_node_id")
        if str(payload.get("repository_url") or "") != self.repository_url:
            raise ValueError("connector_adapter.repository_source_mismatch")
        return ProviderMutationObservationV1(
            connector_id="github",
            action_type="create_issue",
            provider_handle=number,
            request_hash=sha256_payload(provider_request),
            response_hash=response.response_hash,
        )

    def read_issue(
        self,
        *,
        issue_number: str,
        credentials: Mapping[str, str],
    ) -> SourceReadObservationV2:
        number = _required(issue_number, "github.issue_number")
        if not number.isdecimal():
            raise ValueError("connector_adapter.github_issue_number_invalid")
        token = _credential(credentials, "github_token_ref")
        response = self.transport.send(
            HardenedHttpRequestV1(
                method="GET",
                url=f"{self.repository_url}/issues/{quote(number, safe='')}",
                headers={
                    "Accept": "application/vnd.github+json",
                    "Authorization": f"Bearer {token}",
                    "User-Agent": "yuvin-connector-worker/2",
                    "X-GitHub-Api-Version": "2022-11-28",
                },
                body=b"",
            )
        )
        if response.status_code != 200:
            raise ValueError("connector_adapter.github_read_issue_rejected")
        payload = _json_mapping(response.body, "github_read_issue")
        source_number = _required(payload.get("number"), "github.issue_number")
        node_id = _required(payload.get("node_id"), "github.issue_node_id")
        state = _required(payload.get("state"), "github.issue_state")
        if source_number != number:
            raise ValueError("connector_adapter.github_issue_identity_mismatch")
        if str(payload.get("repository_url") or "") != self.repository_url:
            raise ValueError("connector_adapter.repository_source_mismatch")
        return SourceReadObservationV2(
            connector_id="github",
            source_system="github",
            operation="issue.read",
            source_identity={
                "repository_id": self.repository_id,
                "repository_full_name": self.repository_full_name,
                "issue_number": source_number,
                "issue_node_id": node_id,
            },
            observed_state=state,
            payload_hash=response.response_hash,
        )

    def close_issue(
        self,
        request: Mapping[str, Any],
        credentials: Mapping[str, str],
    ) -> ProviderMutationObservationV1:
        if str(request.get("repository_id") or "") != self.repository_id:
            raise ValueError("connector_adapter.repository_binding_mismatch")
        issue_number = _required(
            request.get("issue_number"), "github.issue_number"
        )
        if not issue_number.isdecimal() or int(issue_number) < 1:
            raise ValueError("connector_adapter.github_issue_number_invalid")
        issue_node_id = _required(
            request.get("issue_node_id"), "github.issue_node_id"
        )
        closure_reason = _required(
            request.get("closure_reason"), "github.closure_reason"
        )
        if closure_reason not in _GITHUB_CLOSURE_REASONS:
            raise ValueError("connector_adapter.github_closure_reason_invalid")

        # The mutation is permitted only after an independent provider read
        # proves that the exact bound issue is still open.
        before = self.read_issue(
            issue_number=issue_number,
            credentials=credentials,
        )
        if (
            before.source_identity.get("issue_node_id") != issue_node_id
        ):
            raise ValueError(
                "connector_adapter.github_issue_node_identity_mismatch"
            )
        if before.observed_state != "open":
            raise ValueError("connector_adapter.github_issue_not_open")

        token = _credential(credentials, "github_token_ref")
        provider_request = {
            "repository_id": self.repository_id,
            "issue_number": issue_number,
            "issue_node_id": issue_node_id,
            "closure_reason": closure_reason,
        }
        response = self.transport.send(
            HardenedHttpRequestV1(
                method="PATCH",
                url=(
                    f"{self.repository_url}/issues/"
                    f"{quote(issue_number, safe='')}"
                ),
                headers={
                    "Accept": "application/vnd.github+json",
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/json",
                    "User-Agent": "yuvin-connector-worker/2",
                    "X-GitHub-Api-Version": "2022-11-28",
                },
                body=json.dumps(
                    {
                        "state": "closed",
                        "state_reason": closure_reason,
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8"),
            )
        )
        if response.status_code != 200:
            raise ValueError("connector_adapter.github_close_issue_rejected")
        payload = _json_mapping(response.body, "github_close_issue")
        source_number = _required(
            payload.get("number"), "github.issue_number"
        )
        source_node_id = _required(
            payload.get("node_id"), "github.issue_node_id"
        )
        if source_number != issue_number:
            raise ValueError("connector_adapter.github_issue_identity_mismatch")
        if source_node_id != issue_node_id:
            raise ValueError(
                "connector_adapter.github_issue_node_identity_mismatch"
            )
        if str(payload.get("repository_url") or "") != self.repository_url:
            raise ValueError("connector_adapter.repository_source_mismatch")
        if str(payload.get("state") or "") != "closed":
            raise ValueError("connector_adapter.github_close_state_mismatch")
        return ProviderMutationObservationV1(
            connector_id="github",
            action_type="close_issue",
            provider_handle=source_number,
            request_hash=sha256_payload(provider_request),
            response_hash=response.response_hash,
        )


class _StripeRefundEffectPort:
    def __init__(
        self,
        *,
        transport: HardenedConnectorTransport,
        account_id: str,
        maximum_refund_cents: int,
        allowed_currencies: tuple[str, ...],
    ) -> None:
        self.transport = transport
        self.account_id = _required(account_id, "stripe.account_id")
        if (
            isinstance(maximum_refund_cents, bool)
            or not isinstance(maximum_refund_cents, int)
            or maximum_refund_cents < 1
        ):
            raise ValueError("connector_adapter.stripe_refund_bound_invalid")
        self.maximum_refund_cents = maximum_refund_cents
        self.allowed_currencies = tuple(
            dict.fromkeys(str(item).casefold() for item in allowed_currencies)
        )
        if not self.allowed_currencies or any(
            len(item) != 3 or not item.isalpha()
            for item in self.allowed_currencies
        ):
            raise ValueError("connector_adapter.stripe_currency_allowlist_invalid")

    def issue_refund(
        self,
        request: Mapping[str, Any],
        credentials: Mapping[str, str],
    ) -> ProviderMutationObservationV1:
        payment_intent_id = _required(
            request.get("payment_intent_id"), "stripe.payment_intent_id"
        )
        if not _STRIPE_ID.fullmatch(payment_intent_id):
            raise ValueError("connector_adapter.stripe_payment_intent_id_invalid")
        amount = request.get("amount_cents")
        if isinstance(amount, bool) or not isinstance(amount, int) or amount < 1:
            raise ValueError("connector_adapter.stripe_amount_invalid")
        if amount > self.maximum_refund_cents:
            raise ValueError("connector_adapter.stripe_amount_exceeds_bound")
        currency = _required(request.get("currency"), "stripe.currency").casefold()
        if currency not in self.allowed_currencies:
            raise ValueError("connector_adapter.stripe_currency_not_allowed")
        reason = _required(request.get("reason"), "stripe.reason")
        if reason not in _STRIPE_REASONS:
            raise ValueError("connector_adapter.stripe_reason_invalid")
        idempotency_key = _required(
            request.get("idempotency_key"), "stripe.idempotency_key"
        )
        if len(idempotency_key) > 255:
            raise ValueError("connector_adapter.stripe_idempotency_key_invalid")
        api_key = _credential(credentials, "stripe_account_ref")
        provider_request = {
            "payment_intent_id": payment_intent_id,
            "amount_cents": amount,
            "currency": currency,
            "reason": reason,
            "idempotency_key": idempotency_key,
        }
        response = self.transport.send(
            HardenedHttpRequestV1(
                method="POST",
                url="https://api.stripe.com/v1/refunds",
                headers={
                    "Authorization": f"Bearer {api_key}",
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Idempotency-Key": idempotency_key,
                    "User-Agent": "yuvin-connector-worker/2",
                },
                body=urlencode(
                    {
                        "payment_intent": payment_intent_id,
                        "amount": amount,
                        "reason": reason,
                    }
                ).encode("ascii"),
            )
        )
        if response.status_code != 200:
            raise ValueError("connector_adapter.stripe_refund_rejected")
        payload = _json_mapping(response.body, "stripe_refund")
        refund_id = _required(payload.get("id"), "stripe.refund_id")
        self._validate_refund_payload(
            payload,
            refund_id=refund_id,
            payment_intent_id=payment_intent_id,
            amount=amount,
            currency=currency,
        )
        return ProviderMutationObservationV1(
            connector_id="stripe",
            action_type="issue_refund",
            provider_handle=refund_id,
            request_hash=sha256_payload(provider_request),
            response_hash=response.response_hash,
        )

    def read_refund(
        self,
        *,
        refund_id: str,
        credentials: Mapping[str, str],
    ) -> SourceReadObservationV2:
        normalized_refund_id = _required(refund_id, "stripe.refund_id")
        if not _STRIPE_ID.fullmatch(normalized_refund_id):
            raise ValueError("connector_adapter.stripe_refund_id_invalid")
        api_key = _credential(credentials, "stripe_account_ref")
        response = self.transport.send(
            HardenedHttpRequestV1(
                method="GET",
                url=(
                    "https://api.stripe.com/v1/refunds/"
                    f"{quote(normalized_refund_id, safe='')}"
                ),
                headers={
                    "Authorization": f"Bearer {api_key}",
                    "User-Agent": "yuvin-connector-worker/2",
                },
                body=b"",
            )
        )
        if response.status_code != 200:
            raise ValueError("connector_adapter.stripe_read_refund_rejected")
        payload = _json_mapping(response.body, "stripe_read_refund")
        source_refund_id = _required(payload.get("id"), "stripe.refund_id")
        if source_refund_id != normalized_refund_id:
            raise ValueError("connector_adapter.stripe_refund_identity_mismatch")
        payment_intent_id = _required(
            payload.get("payment_intent"), "stripe.payment_intent_id"
        )
        status = _required(payload.get("status"), "stripe.refund_status")
        currency = _required(payload.get("currency"), "stripe.currency").casefold()
        amount = payload.get("amount")
        if isinstance(amount, bool) or not isinstance(amount, int) or amount < 1:
            raise ValueError("connector_adapter.stripe_amount_invalid")
        return SourceReadObservationV2(
            connector_id="stripe",
            source_system="stripe",
            operation="refund.read",
            source_identity={
                "account_id": self.account_id,
                "payment_intent_id": payment_intent_id,
                "refund_id": source_refund_id,
                "amount_cents": str(amount),
                "currency": currency,
            },
            observed_state=status,
            payload_hash=response.response_hash,
        )

    @staticmethod
    def _validate_refund_payload(
        payload: Mapping[str, Any],
        *,
        refund_id: str,
        payment_intent_id: str,
        amount: int,
        currency: str,
    ) -> None:
        if not _STRIPE_ID.fullmatch(refund_id):
            raise ValueError("connector_adapter.stripe_refund_id_invalid")
        if str(payload.get("payment_intent") or "") != payment_intent_id:
            raise ValueError(
                "connector_adapter.stripe_payment_intent_identity_mismatch"
            )
        if payload.get("amount") != amount:
            raise ValueError("connector_adapter.stripe_amount_source_mismatch")
        if str(payload.get("currency") or "").casefold() != currency:
            raise ValueError("connector_adapter.stripe_currency_source_mismatch")


__all__ = [
    "PROVIDER_MUTATION_OBSERVATION_SCHEMA_VERSION",
    "SOURCE_READ_OBSERVATION_SCHEMA_VERSION",
    "ProviderMutationObservationV1",
    "SourceReadObservationV2",
]
