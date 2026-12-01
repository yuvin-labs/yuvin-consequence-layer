"""Hardened Stripe refund action adapter.

Provider mutations are observations only. Canonical success is owned by the
kernel after an independent source read. The adapter is intentionally bounded
to one Stripe account, test mode, declared currencies, and explicit monetary
ceilings; it exposes no generic Stripe request surface.
"""
from __future__ import annotations

import json
import re
from collections.abc import Mapping
from typing import Any
from urllib.parse import quote, urlencode

from yuvin.kernel.action_proposal_intake_contracts import (
    sha256_payload,
)
from yuvin.kernel.connector_reference_adapters_v2 import (
    ProviderMutationObservationV1,
    SourceReadObservationV2,
)
from yuvin.kernel.connector_transport import (
    HardenedConnectorTransport,
    HardenedHttpRequestV1,
)


_PI_ID = re.compile(r"^pi_[A-Za-z0-9_]+$")
_CHARGE_ID = re.compile(r"^ch_[A-Za-z0-9_]+$")
_REFUND_ID = re.compile(r"^re_[A-Za-z0-9_]+$")
_REFUND_REASONS = frozenset(
    {"duplicate", "fraudulent", "requested_by_customer"}
)
_EFFECT_LOOKUP_MAX_PAGES = 10


def _text(value: Any, label: str, *, maximum: int = 255) -> str:
    normalized = str(value or "").strip()
    if not normalized:
        raise ValueError(f"stripe_payments.{label}_required")
    if len(normalized) > maximum:
        raise ValueError(f"stripe_payments.{label}_too_long")
    return normalized


def _positive_int(value: Any, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"stripe_payments.{label}_invalid")
    return value


def _nonnegative_int(value: Any, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"stripe_payments.{label}_invalid")
    return value


def _json_mapping(body: bytes, label: str) -> dict[str, Any]:
    try:
        payload = json.loads(body.decode("utf-8"))
    except Exception as exc:
        raise ValueError(f"stripe_payments.{label}_invalid") from exc
    if not isinstance(payload, Mapping):
        raise ValueError(f"stripe_payments.{label}_invalid")
    return dict(payload)


class _StripePaymentsEffectPort:
    """Exact Stripe account adapter for governed test-mode payment effects."""

    def __init__(
        self,
        *,
        transport: HardenedConnectorTransport,
        account_id: str,
        maximum_payment_cents: int,
        maximum_refund_cents: int,
        allowed_currencies: tuple[str, ...],
        test_mode_only: bool = True,
    ) -> None:
        self.transport = transport
        self.account_id = _text(account_id, "account_id")
        self.maximum_payment_cents = _positive_int(
            maximum_payment_cents, "maximum_payment_cents"
        )
        self.maximum_refund_cents = _positive_int(
            maximum_refund_cents, "maximum_refund_cents"
        )
        self.allowed_currencies = tuple(
            dict.fromkeys(
                _text(item, "currency", maximum=3).casefold()
                for item in allowed_currencies
            )
        )
        if not self.allowed_currencies or any(
            len(item) != 3 or not item.isalpha()
            for item in self.allowed_currencies
        ):
            raise ValueError("stripe_payments.currency_allowlist_invalid")
        if not test_mode_only:
            raise ValueError("stripe_payments.live_mode_not_admitted")
        self.test_mode_only = True

    @staticmethod
    def _credential(credentials: Mapping[str, str]) -> str:
        value = _text(
            credentials.get("stripe_api_key_ref"),
            "stripe_api_key_ref",
            maximum=512,
        )
        if not value.startswith(("rk_test_", "sk_test_")):
            raise ValueError("stripe_payments.test_key_required")
        return value

    @staticmethod
    def _idempotency(value: Any) -> str:
        return _text(value, "idempotency_key", maximum=255)

    def _list_effect_rows(
        self,
        *,
        endpoint: str,
        query: Mapping[str, Any],
        effect_token: str,
        credentials: Mapping[str, str],
        payment_intent_id: str = "",
    ) -> tuple[list[dict[str, Any]], str]:
        """Find all exact effect-token rows across a bounded Stripe list scan.

        A lost provider response must not turn into a false ``not_observed``
        merely because the object fell off the first 100-row page.  The scan is
        deliberately bounded; a larger result set stays unresolved instead of
        inviting an unsafe blind retry.
        """

        cursor = ""
        response_hashes: list[str] = []
        matching: list[dict[str, Any]] = []
        for _page_number in range(_EFFECT_LOOKUP_MAX_PAGES):
            page_query = {**dict(query), "limit": 100}
            if cursor:
                page_query["starting_after"] = cursor
            payload, response_hash = self._request(
                method="GET",
                path=endpoint + "?" + urlencode(page_query),
                credentials=credentials,
            )
            response_hashes.append(response_hash)
            rows = payload.get("data")
            if payload.get("object") != "list" or not isinstance(rows, list):
                raise ValueError("stripe_payments.effect_lookup_list_invalid")
            matching.extend(
                dict(row)
                for row in rows
                if isinstance(row, Mapping)
                and (
                    not payment_intent_id
                    or str(row.get("payment_intent") or "")
                    == payment_intent_id
                )
                and str(
                    dict(row.get("metadata") or {}).get(
                        "yuvin_effect_token"
                    )
                    or ""
                )
                == effect_token
            )
            has_more = payload.get("has_more", False)
            if not isinstance(has_more, bool):
                raise ValueError("stripe_payments.effect_lookup_pagination_invalid")
            if not has_more:
                return matching, sha256_payload(
                    {"page_response_hashes": response_hashes}
                )
            if not rows or not isinstance(rows[-1], Mapping):
                raise ValueError("stripe_payments.effect_lookup_pagination_invalid")
            cursor = _text(
                rows[-1].get("id"),
                "effect_lookup_page_cursor",
            )
        raise ValueError("stripe_payments.effect_lookup_page_limit")

    def _currency(self, value: Any) -> str:
        currency = _text(value, "currency", maximum=3).casefold()
        if currency not in self.allowed_currencies:
            raise ValueError("stripe_payments.currency_not_allowed")
        return currency

    @staticmethod
    def _identifier(value: Any, pattern: re.Pattern[str], label: str) -> str:
        identifier = _text(value, label)
        if not pattern.fullmatch(identifier):
            raise ValueError(f"stripe_payments.{label}_invalid")
        return identifier

    def _request(
        self,
        *,
        method: str,
        path: str,
        credentials: Mapping[str, str],
        form: Mapping[str, Any] | None = None,
        idempotency_key: str = "",
        stripe_account_id: str = "",
    ) -> tuple[dict[str, Any], str]:
        api_key = self._credential(credentials)
        headers = {
            "Accept": "application/json",
            "Authorization": f"Bearer {api_key}",
            "Stripe-Version": "2026-06-24.dahlia",
            "User-Agent": "yuvin-connector-worker/2",
        }
        body = b""
        if form is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
            body = urlencode(
                {
                    key: str(value).lower()
                    if isinstance(value, bool)
                    else value
                    for key, value in form.items()
                    if value is not None
                }
            ).encode("utf-8")
        if idempotency_key:
            headers["Idempotency-Key"] = self._idempotency(idempotency_key)
        if stripe_account_id:
            connected_account = _text(
                stripe_account_id,
                "connected_account_id",
            )
            if not re.fullmatch(r"acct_[A-Za-z0-9_]+", connected_account):
                raise ValueError(
                    "stripe_payments.connected_account_id_invalid"
                )
            headers["Stripe-Account"] = connected_account
        response = self.transport.send(
            HardenedHttpRequestV1(
                method=method,
                url=f"https://api.stripe.com{path}",
                headers=headers,
                body=body,
            )
        )
        if response.status_code != 200:
            raise ValueError(
                f"stripe_payments.provider_rejected:{response.status_code}"
            )
        return (
            _json_mapping(response.body, "provider_response"),
            response.response_hash,
        )

    @staticmethod
    def _assert_test_mode(payload: Mapping[str, Any]) -> None:
        if payload.get("livemode") is not False:
            raise ValueError("stripe_payments.live_mode_response_rejected")

    @staticmethod
    def _assert_optional_test_mode(payload: Mapping[str, Any]) -> None:
        if "livemode" in payload and payload.get("livemode") is not False:
            raise ValueError("stripe_payments.live_mode_response_rejected")

    def read_payment_intent(
        self,
        *,
        payment_intent_id: str,
        credentials: Mapping[str, str],
    ) -> SourceReadObservationV2:
        intent_id = self._identifier(
            payment_intent_id, _PI_ID, "payment_intent_id"
        )
        payload, response_hash = self._request(
            method="GET",
            path=f"/v1/payment_intents/{quote(intent_id, safe='')}",
            credentials=credentials,
        )
        self._assert_test_mode(payload)
        if str(payload.get("id") or "") != intent_id:
            raise ValueError(
                "stripe_payments.payment_intent_identity_mismatch"
            )
        return self._payment_intent_observation(
            payload=payload,
            response_hash=response_hash,
            expected_payment_intent_id=intent_id,
        )


    def _payment_intent_observation(
        self,
        *,
        payload: Mapping[str, Any],
        response_hash: str,
        expected_payment_intent_id: str,
        operation: str = "payment_intent.read",
    ) -> SourceReadObservationV2:
        self._assert_test_mode(payload)
        if (
            str(payload.get("id") or "")
            != expected_payment_intent_id
        ):
            raise ValueError(
                "stripe_payments.payment_intent_identity_mismatch"
            )
        currency = self._currency(payload.get("currency"))
        status = _text(payload.get("status"), "payment_intent_status")
        amount = _positive_int(payload.get("amount"), "amount_cents")
        amount_received = _nonnegative_int(
            payload.get("amount_received"), "amount_received_cents"
        )
        amount_capturable = _nonnegative_int(
            payload.get("amount_capturable"), "amount_capturable_cents"
        )
        return SourceReadObservationV2(
            connector_id="stripe",
            source_system="stripe",
            operation=operation,
            source_identity={
                "account_id": self.account_id,
                "payment_intent_id": expected_payment_intent_id,
                "amount_cents": str(amount),
                "amount_received_cents": str(amount_received),
                "amount_capturable_cents": str(amount_capturable),
                "currency": currency,
                "capture_method": str(
                    payload.get("capture_method") or ""
                ),
                "latest_charge_id": str(payload.get("latest_charge") or ""),
            },
            observed_state=status,
            payload_hash=response_hash,
        )


    def _require_payment_state(
        self,
        *,
        payment_intent_id: str,
        expected_status: str,
        credentials: Mapping[str, str],
    ) -> SourceReadObservationV2:
        observation = self.read_payment_intent(
            payment_intent_id=payment_intent_id,
            credentials=credentials,
        )
        if observation.observed_state != expected_status:
            raise ValueError(
                "stripe_payments.payment_intent_state_mismatch"
            )
        return observation


    def _read_charge(
        self,
        *,
        charge_id: str,
        credentials: Mapping[str, str],
    ) -> dict[str, Any]:
        normalized = self._identifier(charge_id, _CHARGE_ID, "charge_id")
        payload, _ = self._request(
            method="GET",
            path=f"/v1/charges/{quote(normalized, safe='')}",
            credentials=credentials,
        )
        self._assert_test_mode(payload)
        if str(payload.get("id") or "") != normalized:
            raise ValueError("stripe_payments.charge_identity_mismatch")
        return payload

    def read_charge(
        self,
        *,
        charge_id: str,
        credentials: Mapping[str, str],
    ) -> SourceReadObservationV2:
        """Return the exact refundable ceiling without customer data."""

        payload = self._read_charge(
            charge_id=charge_id, credentials=credentials
        )
        normalized = self._identifier(
            charge_id, _CHARGE_ID, "charge_id"
        )
        amount = _positive_int(payload.get("amount"), "charge_amount")
        refunded = _nonnegative_int(
            payload.get("amount_refunded"), "amount_refunded"
        )
        refundable = amount - refunded
        if refundable < 0:
            raise ValueError("stripe_payments.refundable_amount_invalid")
        return SourceReadObservationV2(
            connector_id="stripe",
            source_system="stripe",
            operation="charge.read",
            source_identity={
                "account_id": self.account_id,
                "charge_id": normalized,
                "payment_intent_id": str(
                    payload.get("payment_intent") or ""
                ),
                "amount_cents": str(amount),
                "amount_refunded_cents": str(refunded),
                "refundable_amount_cents": str(refundable),
                "currency": self._currency(payload.get("currency")),
                "disputed": str(bool(payload.get("disputed"))).lower(),
            },
            observed_state=(
                "refundable" if refundable > 0 else "fully_refunded"
            ),
            payload_hash=sha256_payload(
                {
                    "charge_id": normalized,
                    "payment_intent_id": str(
                        payload.get("payment_intent") or ""
                    ),
                    "amount": amount,
                    "amount_refunded": refunded,
                    "currency": str(
                        payload.get("currency") or ""
                    ).casefold(),
                    "disputed": bool(payload.get("disputed")),
                }
            ),
        )

    def issue_refund(
        self,
        request: Mapping[str, Any],
        credentials: Mapping[str, str],
    ) -> ProviderMutationObservationV1:
        payment_intent_id = self._identifier(
            request.get("payment_intent_id"), _PI_ID, "payment_intent_id"
        )
        payment = self._require_payment_state(
            payment_intent_id=payment_intent_id,
            expected_status="succeeded",
            credentials=credentials,
        )
        charge_id = self._identifier(
            request.get("expected_charge_id"), _CHARGE_ID, "charge_id"
        )
        if payment.source_identity.get("latest_charge_id") != charge_id:
            raise ValueError("stripe_payments.charge_identity_mismatch")
        charge = self._read_charge(
            charge_id=charge_id, credentials=credentials
        )
        if str(charge.get("payment_intent") or "") != payment_intent_id:
            raise ValueError(
                "stripe_payments.charge_payment_identity_mismatch"
            )
        charge_amount = _positive_int(charge.get("amount"), "charge_amount")
        amount_refunded = _nonnegative_int(
            charge.get("amount_refunded"), "amount_refunded"
        )
        refundable = charge_amount - amount_refunded
        expected_refundable = _positive_int(
            request.get("expected_refundable_amount_cents"),
            "expected_refundable_amount_cents",
        )
        amount = _positive_int(request.get("amount_cents"), "amount_cents")
        if (
            refundable != expected_refundable
            or amount > refundable
            or amount > self.maximum_refund_cents
        ):
            raise ValueError("stripe_payments.refundable_amount_mismatch")
        currency = self._currency(request.get("currency"))
        if (
            str(charge.get("currency") or "").casefold() != currency
            or payment.source_identity.get("currency") != currency
        ):
            raise ValueError("stripe_payments.currency_source_mismatch")
        reason = _text(request.get("reason"), "refund_reason")
        if reason not in _REFUND_REASONS:
            raise ValueError("stripe_payments.refund_reason_invalid")
        idempotency_key = self._idempotency(
            request.get("idempotency_key")
        )
        payload, response_hash = self._request(
            method="POST",
            path="/v1/refunds",
            credentials=credentials,
            form={
                # Stripe accepts a Charge or PaymentIntent.  The latter lets
                # Stripe select the then-current latest Charge, which can
                # change after our exact source precondition was read.  Bind
                # the mutation to the same Charge we validated instead.
                "charge": charge_id,
                "amount": amount,
                "reason": reason,
                "metadata[yuvin_effect_token]": idempotency_key,
            },
            idempotency_key=idempotency_key,
        )
        # Refund objects omit `livemode` in Stripe API 2026-06-24. The exact
        # parent PaymentIntent and Charge were both independently re-read
        # above and passed strict test-mode validation under a test key.
        self._assert_optional_test_mode(payload)
        refund_id = self._identifier(
            payload.get("id"), _REFUND_ID, "refund_id"
        )
        if (
            str(payload.get("payment_intent") or "")
            != payment_intent_id
            or str(payload.get("charge") or "") != charge_id
            or payload.get("amount") != amount
            or str(payload.get("currency") or "").casefold() != currency
        ):
            raise ValueError("stripe_payments.refund_source_mismatch")
        return ProviderMutationObservationV1(
            connector_id="stripe",
            action_type="issue_refund",
            provider_handle=refund_id,
            request_hash=sha256_payload(
                {
                    "payment_intent_id": payment_intent_id,
                    "charge_id": charge_id,
                    "amount_cents": amount,
                    "expected_refundable_amount_cents": expected_refundable,
                    "currency": currency,
                    "reason": reason,
                    "idempotency_key": idempotency_key,
                }
            ),
            response_hash=response_hash,
        )

    def read_refund(
        self,
        *,
        refund_id: str,
        payment_intent_id: str,
        expected_charge_id: str,
        expected_amount_cents: int,
        expected_currency: str,
        credentials: Mapping[str, str],
    ) -> SourceReadObservationV2:
        normalized = self._identifier(refund_id, _REFUND_ID, "refund_id")
        normalized_payment = self._identifier(
            payment_intent_id, _PI_ID, "payment_intent_id"
        )
        self.read_payment_intent(
            payment_intent_id=normalized_payment,
            credentials=credentials,
        )
        payload, response_hash = self._request(
            method="GET",
            path=f"/v1/refunds/{quote(normalized, safe='')}",
            credentials=credentials,
        )
        if str(payload.get("id") or "") != normalized:
            raise ValueError("stripe_payments.refund_identity_mismatch")
        return self._refund_observation(
            payload=payload,
            response_hash=response_hash,
            expected_refund_id=normalized,
            expected_payment_intent_id=normalized_payment,
            expected_charge_id=expected_charge_id,
            expected_amount_cents=expected_amount_cents,
            expected_currency=expected_currency,
        )

    def read_refund_by_effect(
        self,
        *,
        payment_intent_id: str,
        effect_token: str,
        expected_charge_id: str,
        expected_amount_cents: int,
        expected_currency: str,
        credentials: Mapping[str, str],
    ) -> SourceReadObservationV2:
        """Reconcile a lost refund response by PI and exact effect metadata."""

        normalized_payment = self._identifier(
            payment_intent_id, _PI_ID, "payment_intent_id"
        )
        normalized_effect = self._idempotency(effect_token)
        self.read_payment_intent(
            payment_intent_id=normalized_payment,
            credentials=credentials,
        )
        matching, response_hash = self._list_effect_rows(
            endpoint="/v1/refunds",
            query={"payment_intent": normalized_payment},
            effect_token=normalized_effect,
            credentials=credentials,
            payment_intent_id=normalized_payment,
        )
        if not matching:
            return SourceReadObservationV2(
                connector_id="stripe",
                source_system="stripe",
                operation="refund.read_by_effect",
                source_identity={
                    "account_id": self.account_id,
                    "payment_intent_id": normalized_payment,
                    "refund_id": "",
                    "effect_token_hash": sha256_payload(
                        {"effect_token": normalized_effect}
                    ),
                },
                observed_state="not_observed",
                payload_hash=response_hash,
            )
        if len(matching) != 1:
            raise ValueError("stripe_payments.refund_effect_ambiguous")
        refund_id = self._identifier(
            matching[0].get("id"), _REFUND_ID, "refund_id"
        )
        return self._refund_observation(
            payload=matching[0],
            response_hash=response_hash,
            expected_refund_id=refund_id,
            expected_payment_intent_id=normalized_payment,
            expected_charge_id=expected_charge_id,
            expected_amount_cents=expected_amount_cents,
            expected_currency=expected_currency,
            operation="refund.read_by_effect",
        )

    def _refund_observation(
        self,
        *,
        payload: Mapping[str, Any],
        response_hash: str,
        expected_refund_id: str,
        expected_payment_intent_id: str,
        expected_charge_id: str,
        expected_amount_cents: int,
        expected_currency: str,
        operation: str = "refund.read",
    ) -> SourceReadObservationV2:
        self._assert_optional_test_mode(payload)
        if str(payload.get("id") or "") != expected_refund_id:
            raise ValueError("stripe_payments.refund_identity_mismatch")
        if (
            str(payload.get("payment_intent") or "")
            != expected_payment_intent_id
        ):
            raise ValueError(
                "stripe_payments.refund_payment_identity_mismatch"
            )
        expected_charge = self._identifier(
            expected_charge_id, _CHARGE_ID, "charge_id"
        )
        amount = _positive_int(payload.get("amount"), "amount_cents")
        currency = self._currency(payload.get("currency"))
        if (
            str(payload.get("charge") or "") != expected_charge
            or amount != _positive_int(
                expected_amount_cents, "expected_amount_cents"
            )
            or currency != self._currency(expected_currency)
        ):
            raise ValueError("stripe_payments.refund_source_mismatch")
        return SourceReadObservationV2(
            connector_id="stripe",
            source_system="stripe",
            operation=operation,
            source_identity={
                "account_id": self.account_id,
                "refund_id": expected_refund_id,
                "payment_intent_id": str(
                    payload.get("payment_intent") or ""
                ),
                "charge_id": str(payload.get("charge") or ""),
                "amount_cents": str(amount),
                "currency": currency,
            },
            observed_state=_text(payload.get("status"), "refund_status"),
            payload_hash=response_hash,
        )



__all__: list[str] = []
