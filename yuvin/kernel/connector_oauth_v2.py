"""Fail-closed OAuth authorization-code + PKCE transaction coordination.

State, authorization codes, code verifiers, client identifiers, and provider
tokens are never persisted in the OAuth transaction database. State is stored
as a hash; verifier/client/token material is held by a connector secret
provider and represented elsewhere only by tenant/connection-bound references.
"""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping
from urllib.parse import urlencode, urlsplit, urlunsplit

from yuvin.kernel.action_proposal_intake_contracts import (
    canonical_json,
    sha256_payload,
)
from yuvin.kernel.connector_connections import (
    ConnectorSecretProvider,
    ConnectorSecretRefV1,
)


OAUTH_TRANSACTION_SCHEMA_VERSION = "yuvin.connector_oauth_transaction.v1"
OAUTH_START_SCHEMA_VERSION = "yuvin.connector_oauth_start.v1"
OAUTH_TOKEN_EXCHANGE_REQUEST_SCHEMA_VERSION = (
    "yuvin.connector_oauth_token_exchange_request.v1"
)
OAUTH_COMPLETION_SCHEMA_VERSION = "yuvin.connector_oauth_completion.v1"
_STATUS_CREATED = "created"
_STATUS_CLAIMED = "exchange_claimed"
_STATUS_UNKNOWN = "exchange_unknown"
_STATUS_COMPLETED = "completed"
_STATUSES = frozenset(
    {_STATUS_CREATED, _STATUS_CLAIMED, _STATUS_UNKNOWN, _STATUS_COMPLETED}
)


def _required(value: Any, label: str) -> str:
    text = str(value or "").strip()
    if not text:
        raise ValueError(f"connector_oauth.{label}_required")
    return text


def _utc(value: datetime | str) -> datetime:
    if isinstance(value, datetime):
        parsed = value
    else:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _iso(value: datetime | str) -> str:
    return _utc(value).isoformat().replace("+00:00", "Z")


def _tuple(values: Any, label: str, *, required: bool = False) -> tuple[str, ...]:
    if not isinstance(values, (tuple, list)):
        raise ValueError(f"connector_oauth.{label}_list_required")
    normalized = tuple(_required(item, f"{label}.item") for item in values)
    if required and not normalized:
        raise ValueError(f"connector_oauth.{label}_required")
    if len(normalized) != len(set(normalized)):
        raise ValueError(f"connector_oauth.{label}_duplicate")
    return normalized


def _https_url(value: Any, label: str) -> str:
    text = _required(value, label)
    parts = urlsplit(text)
    if parts.scheme.casefold() != "https":
        raise ValueError(f"connector_oauth.{label}_https_required")
    if parts.username is not None or parts.password is not None:
        raise ValueError(f"connector_oauth.{label}_url_credentials_rejected")
    if not parts.hostname or parts.fragment:
        raise ValueError(f"connector_oauth.{label}_invalid")
    return urlunsplit(parts)


def _state_hash(state: str) -> str:
    return sha256_payload({"oauth_state": _required(state, "state")})


def _pkce_challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


@dataclass(frozen=True)
class OAuthTransactionV1:
    transaction_id: str
    state_hash: str
    tenant_id: str
    connection_id: str
    connector_id: str
    token_endpoint: str
    redirect_uri_hash: str
    client_id_hash: str
    code_verifier_ref: ConnectorSecretRefV1
    client_id_ref: ConnectorSecretRefV1
    requested_scopes: tuple[str, ...]
    resource_selectors: tuple[str, ...]
    status: str
    created_at: str
    expires_at: str
    updated_at: str
    state_version: int
    reason_code: str
    transaction_hash: str
    schema_version: str = OAUTH_TRANSACTION_SCHEMA_VERSION

    def _hash_payload(self) -> dict[str, Any]:
        payload = self.to_dict()
        payload.pop("transaction_hash", None)
        return payload

    def to_dict(self) -> dict[str, Any]:
        return {
            "transaction_id": self.transaction_id,
            "state_hash": self.state_hash,
            "tenant_id": self.tenant_id,
            "connection_id": self.connection_id,
            "connector_id": self.connector_id,
            "token_endpoint": self.token_endpoint,
            "redirect_uri_hash": self.redirect_uri_hash,
            "client_id_hash": self.client_id_hash,
            "code_verifier_ref": self.code_verifier_ref.to_dict(),
            "client_id_ref": self.client_id_ref.to_dict(),
            "requested_scopes": list(self.requested_scopes),
            "resource_selectors": list(self.resource_selectors),
            "status": self.status,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "updated_at": self.updated_at,
            "state_version": self.state_version,
            "reason_code": self.reason_code,
            "transaction_hash": self.transaction_hash,
            "schema_version": self.schema_version,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "OAuthTransactionV1":
        transaction = cls(
            transaction_id=_required(value.get("transaction_id"), "transaction_id"),
            state_hash=_required(value.get("state_hash"), "state_hash"),
            tenant_id=_required(value.get("tenant_id"), "tenant_id"),
            connection_id=_required(value.get("connection_id"), "connection_id"),
            connector_id=_required(value.get("connector_id"), "connector_id"),
            token_endpoint=_https_url(value.get("token_endpoint"), "token_endpoint"),
            redirect_uri_hash=_required(
                value.get("redirect_uri_hash"), "redirect_uri_hash"
            ),
            client_id_hash=_required(value.get("client_id_hash"), "client_id_hash"),
            code_verifier_ref=ConnectorSecretRefV1.from_dict(
                value.get("code_verifier_ref") or {}
            ),
            client_id_ref=ConnectorSecretRefV1.from_dict(
                value.get("client_id_ref") or {}
            ),
            requested_scopes=_tuple(
                value.get("requested_scopes") or [], "requested_scopes", required=True
            ),
            resource_selectors=_tuple(
                value.get("resource_selectors") or [],
                "resource_selectors",
                required=True,
            ),
            status=_required(value.get("status"), "status"),
            created_at=_iso(value.get("created_at")),
            expires_at=_iso(value.get("expires_at")),
            updated_at=_iso(value.get("updated_at")),
            state_version=int(value.get("state_version") or 0),
            reason_code=_required(value.get("reason_code"), "reason_code"),
            transaction_hash=_required(
                value.get("transaction_hash"), "transaction_hash"
            ),
        )
        if transaction.status not in _STATUSES or transaction.state_version < 1:
            raise ValueError("connector_oauth.transaction_state_invalid")
        if (
            transaction.code_verifier_ref.tenant_id != transaction.tenant_id
            or transaction.code_verifier_ref.connection_id
            != transaction.connection_id
            or transaction.client_id_ref.tenant_id != transaction.tenant_id
            or transaction.client_id_ref.connection_id
            != transaction.connection_id
        ):
            raise ValueError("connector_oauth.secret_reference_binding_mismatch")
        if sha256_payload(transaction._hash_payload()) != transaction.transaction_hash:
            raise ValueError("connector_oauth.transaction_hash_mismatch")
        return transaction


@dataclass(frozen=True, repr=False)
class OAuthAuthorizationStartV1:
    transaction_id: str
    authorization_url: str
    state: str = field(repr=False, compare=False)
    code_verifier: str = field(repr=False, compare=False)
    expires_at: str
    schema_version: str = OAUTH_START_SCHEMA_VERSION

    def __repr__(self) -> str:
        return (
            "OAuthAuthorizationStartV1("
            f"transaction_id={self.transaction_id!r}, "
            "authorization_url=<browser-bound>, state=<redacted>, "
            "code_verifier=<redacted>)"
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "transaction_id": self.transaction_id,
            "authorization_url": self.authorization_url,
            "state": "<browser-bound>",
            "expires_at": self.expires_at,
            "schema_version": self.schema_version,
        }


@dataclass(frozen=True, repr=False)
class OAuthTokenExchangeRequestV1:
    transaction_id: str
    tenant_id: str
    connection_id: str
    connector_id: str
    token_endpoint: str
    redirect_uri: str
    client_id: str = field(repr=False)
    code: str = field(repr=False)
    code_verifier: str = field(repr=False)
    schema_version: str = OAUTH_TOKEN_EXCHANGE_REQUEST_SCHEMA_VERSION

    def __repr__(self) -> str:
        return (
            "OAuthTokenExchangeRequestV1("
            f"transaction_id={self.transaction_id!r}, "
            "client_id=<redacted>, code=<redacted>, code_verifier=<redacted>)"
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "transaction_id": self.transaction_id,
            "tenant_id": self.tenant_id,
            "connection_id": self.connection_id,
            "connector_id": self.connector_id,
            "token_endpoint": self.token_endpoint,
            "redirect_uri_hash": sha256_payload(
                {"redirect_uri": self.redirect_uri}
            ),
            "client_id_hash": sha256_payload({"client_id": self.client_id}),
            "code_hash": sha256_payload({"code": self.code}),
            "code_verifier_hash": sha256_payload(
                {"code_verifier": self.code_verifier}
            ),
            "schema_version": self.schema_version,
        }


@dataclass(frozen=True, repr=False)
class OAuthCompletionV1:
    transaction_id: str
    tenant_id: str
    connection_id: str
    connector_id: str
    status: str
    access_token_ref: ConnectorSecretRefV1
    refresh_token_ref: ConnectorSecretRefV1 | None
    granted_scopes: tuple[str, ...]
    token_type: str
    token_expires_at: str
    completed_at: str
    schema_version: str = OAUTH_COMPLETION_SCHEMA_VERSION

    def __repr__(self) -> str:
        return (
            "OAuthCompletionV1("
            f"transaction_id={self.transaction_id!r}, status={self.status!r}, "
            "tokens=<redacted>)"
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "transaction_id": self.transaction_id,
            "tenant_id": self.tenant_id,
            "connection_id": self.connection_id,
            "connector_id": self.connector_id,
            "status": self.status,
            "access_token_ref": self.access_token_ref.to_dict(),
            "refresh_token_ref": (
                self.refresh_token_ref.to_dict()
                if self.refresh_token_ref is not None
                else None
            ),
            "granted_scopes": list(self.granted_scopes),
            "token_type": self.token_type,
            "token_expires_at": self.token_expires_at,
            "completed_at": self.completed_at,
            "secret_values": "<never emitted>",
            "schema_version": self.schema_version,
        }


class SQLiteOAuthTransactionStore:
    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS connector_oauth_transactions (
                    state_hash TEXT PRIMARY KEY,
                    transaction_id TEXT NOT NULL UNIQUE,
                    tenant_id TEXT NOT NULL,
                    connection_id TEXT NOT NULL,
                    connector_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    state_version INTEGER NOT NULL,
                    payload_json TEXT NOT NULL
                )
                """
            )

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(str(self.path), timeout=30)
        try:
            connection.execute("BEGIN IMMEDIATE")
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def create(self, transaction: OAuthTransactionV1) -> OAuthTransactionV1:
        with self._connect() as connection:
            try:
                connection.execute(
                    """
                    INSERT INTO connector_oauth_transactions
                    (state_hash, transaction_id, tenant_id, connection_id,
                     connector_id, status, state_version, payload_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        transaction.state_hash,
                        transaction.transaction_id,
                        transaction.tenant_id,
                        transaction.connection_id,
                        transaction.connector_id,
                        transaction.status,
                        transaction.state_version,
                        canonical_json(transaction.to_dict()),
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise ValueError("connector_oauth.transaction_already_exists") from exc
        return transaction

    def get_by_state(self, state: str) -> OAuthTransactionV1 | None:
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT payload_json FROM connector_oauth_transactions
                WHERE state_hash = ?
                """,
                (_state_hash(state),),
            ).fetchone()
        return (
            OAuthTransactionV1.from_dict(json.loads(str(row[0])))
            if row is not None
            else None
        )

    def claim_callback(
        self,
        *,
        state: str,
        tenant_id: str,
        connection_id: str,
        connector_id: str,
        redirect_uri: str,
        now: datetime,
    ) -> OAuthTransactionV1:
        state_digest = _state_hash(state)
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT payload_json FROM connector_oauth_transactions
                WHERE state_hash = ?
                """,
                (state_digest,),
            ).fetchone()
            if row is None:
                raise ValueError("connector_oauth.state_not_found")
            current = OAuthTransactionV1.from_dict(json.loads(str(row[0])))
            if (
                current.tenant_id != tenant_id
                or current.connection_id != connection_id
                or current.connector_id != connector_id
                or current.redirect_uri_hash
                != sha256_payload({"redirect_uri": _https_url(redirect_uri, "redirect_uri")})
            ):
                raise ValueError("connector_oauth.callback_binding_mismatch")
            if _utc(now) >= _utc(current.expires_at):
                raise ValueError("connector_oauth.transaction_expired")
            if current.status == _STATUS_COMPLETED:
                raise ValueError("connector_oauth.transaction_already_consumed")
            if current.status == _STATUS_UNKNOWN:
                raise ValueError("connector_oauth.exchange_unknown")
            if current.status != _STATUS_CREATED:
                raise ValueError("connector_oauth.exchange_unknown")
            claimed = self._updated(
                current,
                status=_STATUS_CLAIMED,
                reason_code="oauth_callback_claimed",
                now=now,
            )
            cursor = connection.execute(
                """
                UPDATE connector_oauth_transactions
                SET status = ?, state_version = ?, payload_json = ?
                WHERE state_hash = ? AND state_version = ? AND status = ?
                """,
                (
                    claimed.status,
                    claimed.state_version,
                    canonical_json(claimed.to_dict()),
                    state_digest,
                    current.state_version,
                    _STATUS_CREATED,
                ),
            )
            if cursor.rowcount != 1:
                raise ValueError("connector_oauth.exchange_unknown")
            return claimed

    def mark_exchange_unknown(
        self, transaction: OAuthTransactionV1, *, now: datetime
    ) -> OAuthTransactionV1:
        return self._transition(
            transaction,
            to_status=_STATUS_UNKNOWN,
            reason_code="token_exchange_outcome_unknown",
            now=now,
        )

    def mark_completed(
        self, transaction: OAuthTransactionV1, *, now: datetime
    ) -> OAuthTransactionV1:
        return self._transition(
            transaction,
            to_status=_STATUS_COMPLETED,
            reason_code="oauth_tokens_stored",
            now=now,
        )

    def _transition(
        self,
        transaction: OAuthTransactionV1,
        *,
        to_status: str,
        reason_code: str,
        now: datetime,
    ) -> OAuthTransactionV1:
        updated = self._updated(
            transaction,
            status=to_status,
            reason_code=reason_code,
            now=now,
        )
        with self._connect() as connection:
            cursor = connection.execute(
                """
                UPDATE connector_oauth_transactions
                SET status = ?, state_version = ?, payload_json = ?
                WHERE state_hash = ? AND state_version = ? AND status = ?
                """,
                (
                    updated.status,
                    updated.state_version,
                    canonical_json(updated.to_dict()),
                    transaction.state_hash,
                    transaction.state_version,
                    transaction.status,
                ),
            )
            if cursor.rowcount != 1:
                raise ValueError("connector_oauth.transaction_state_conflict")
        return updated

    @staticmethod
    def _updated(
        transaction: OAuthTransactionV1,
        *,
        status: str,
        reason_code: str,
        now: datetime,
    ) -> OAuthTransactionV1:
        candidate = replace(
            transaction,
            status=status,
            updated_at=_iso(now),
            state_version=transaction.state_version + 1,
            reason_code=reason_code,
            transaction_hash="",
        )
        return replace(
            candidate,
            transaction_hash=sha256_payload(candidate._hash_payload()),
        )


class OAuthPkceCoordinator:
    def __init__(
        self,
        *,
        transaction_store: SQLiteOAuthTransactionStore,
        secret_provider: ConnectorSecretProvider,
        state_ttl_seconds: int = 600,
    ) -> None:
        if state_ttl_seconds < 60 or state_ttl_seconds > 900:
            raise ValueError("connector_oauth.state_ttl_invalid")
        self.transaction_store = transaction_store
        self.secret_provider = secret_provider
        self.state_ttl_seconds = state_ttl_seconds

    def start(
        self,
        *,
        tenant_id: str,
        connection_id: str,
        connector_id: str,
        authorization_endpoint: str,
        token_endpoint: str,
        redirect_uri: str,
        client_id: str,
        scopes: tuple[str, ...],
        resource_selectors: tuple[str, ...],
        now: datetime,
    ) -> OAuthAuthorizationStartV1:
        tenant = _required(tenant_id, "tenant_id")
        connection = _required(connection_id, "connection_id")
        connector = _required(connector_id, "connector_id")
        authorization_url = _https_url(
            authorization_endpoint, "authorization_endpoint"
        )
        token_url = _https_url(token_endpoint, "token_endpoint")
        redirect = _https_url(redirect_uri, "redirect_uri")
        client = _required(client_id, "client_id")
        scope_values = _tuple(scopes, "scopes", required=True)
        resources = _tuple(
            resource_selectors, "resource_selectors", required=True
        )
        issued = _utc(now)
        state = secrets.token_urlsafe(48)
        verifier = secrets.token_urlsafe(64)
        transaction_id = sha256_payload(
            {
                "tenant_id": tenant,
                "connection_id": connection,
                "connector_id": connector,
                "state_hash": _state_hash(state),
                "nonce": secrets.token_urlsafe(24),
            }
        )
        version = transaction_id.removeprefix("sha256:")[:24]
        verifier_ref = ConnectorSecretRefV1(
            tenant_id=tenant,
            connection_id=connection,
            provider=getattr(self.secret_provider, "provider_id", "secret_provider"),
            name="oauth_pkce_verifier_ref",
            version=version,
        )
        client_ref = ConnectorSecretRefV1(
            tenant_id=tenant,
            connection_id=connection,
            provider=getattr(self.secret_provider, "provider_id", "secret_provider"),
            name="oauth_client_id_ref",
            version=version,
        )
        self.secret_provider.put(verifier_ref, verifier)
        self.secret_provider.put(client_ref, client)
        transaction = OAuthTransactionV1(
            transaction_id=transaction_id,
            state_hash=_state_hash(state),
            tenant_id=tenant,
            connection_id=connection,
            connector_id=connector,
            token_endpoint=token_url,
            redirect_uri_hash=sha256_payload({"redirect_uri": redirect}),
            client_id_hash=sha256_payload({"client_id": client}),
            code_verifier_ref=verifier_ref,
            client_id_ref=client_ref,
            requested_scopes=scope_values,
            resource_selectors=resources,
            status=_STATUS_CREATED,
            created_at=_iso(issued),
            expires_at=_iso(issued + timedelta(seconds=self.state_ttl_seconds)),
            updated_at=_iso(issued),
            state_version=1,
            reason_code="oauth_pkce_started",
            transaction_hash="",
        )
        transaction = replace(
            transaction,
            transaction_hash=sha256_payload(transaction._hash_payload()),
        )
        try:
            self.transaction_store.create(transaction)
        except Exception:
            self.secret_provider.delete(verifier_ref)
            self.secret_provider.delete(client_ref)
            raise
        parts = urlsplit(authorization_url)
        query = urlencode(
            {
                "response_type": "code",
                "client_id": client,
                "redirect_uri": redirect,
                "scope": " ".join(scope_values),
                "state": state,
                "code_challenge": _pkce_challenge(verifier),
                "code_challenge_method": "S256",
            }
        )
        browser_url = urlunsplit(
            (parts.scheme, parts.netloc, parts.path, query, "")
        )
        return OAuthAuthorizationStartV1(
            transaction_id=transaction_id,
            authorization_url=browser_url,
            state=state,
            code_verifier=verifier,
            expires_at=transaction.expires_at,
        )

    def complete(
        self,
        *,
        tenant_id: str,
        connection_id: str,
        connector_id: str,
        state: str,
        code: str,
        redirect_uri: str,
        token_exchanger: Callable[
            [OAuthTokenExchangeRequestV1], Mapping[str, Any]
        ],
        now: datetime,
    ) -> OAuthCompletionV1:
        callback_time = _utc(now)
        claimed = self.transaction_store.claim_callback(
            state=state,
            tenant_id=_required(tenant_id, "tenant_id"),
            connection_id=_required(connection_id, "connection_id"),
            connector_id=_required(connector_id, "connector_id"),
            redirect_uri=redirect_uri,
            now=callback_time,
        )
        verifier = self.secret_provider.resolve(claimed.code_verifier_ref)
        client_id = self.secret_provider.resolve(claimed.client_id_ref)
        request = OAuthTokenExchangeRequestV1(
            transaction_id=claimed.transaction_id,
            tenant_id=claimed.tenant_id,
            connection_id=claimed.connection_id,
            connector_id=claimed.connector_id,
            token_endpoint=claimed.token_endpoint,
            redirect_uri=_https_url(redirect_uri, "redirect_uri"),
            client_id=client_id,
            code=_required(code, "authorization_code"),
            code_verifier=verifier,
        )
        try:
            token_response = token_exchanger(request)
            if not isinstance(token_response, Mapping):
                raise ValueError("connector_oauth.token_response_mapping_required")
            access_token = _required(
                token_response.get("access_token"), "access_token"
            )
            refresh_token = str(token_response.get("refresh_token") or "").strip()
            token_type = str(token_response.get("token_type") or "bearer").strip()
            expires_in = int(token_response.get("expires_in") or 3600)
            if expires_in < 1 or expires_in > 86_400:
                raise ValueError("connector_oauth.token_expiry_invalid")
            scope_raw = token_response.get("scope")
            if isinstance(scope_raw, str):
                granted_scopes = tuple(
                    item for item in scope_raw.replace(",", " ").split() if item
                )
            elif isinstance(scope_raw, (tuple, list)):
                granted_scopes = _tuple(scope_raw, "granted_scopes", required=True)
            else:
                granted_scopes = claimed.requested_scopes
            missing = set(claimed.requested_scopes) - set(granted_scopes)
            if missing:
                raise ValueError("connector_oauth.required_scope_missing")
            token_version = claimed.transaction_id.removeprefix("sha256:")[:24]
            provider_id = getattr(
                self.secret_provider, "provider_id", "secret_provider"
            )
            access_ref = ConnectorSecretRefV1(
                tenant_id=claimed.tenant_id,
                connection_id=claimed.connection_id,
                provider=provider_id,
                name="oauth_access_token_ref",
                version=token_version,
            )
            refresh_ref = (
                ConnectorSecretRefV1(
                    tenant_id=claimed.tenant_id,
                    connection_id=claimed.connection_id,
                    provider=provider_id,
                    name="oauth_refresh_token_ref",
                    version=token_version,
                )
                if refresh_token
                else None
            )
            self.secret_provider.put(access_ref, access_token)
            if refresh_ref is not None:
                self.secret_provider.put(refresh_ref, refresh_token)
        except Exception:
            self.transaction_store.mark_exchange_unknown(
                claimed, now=callback_time
            )
            raise
        self.transaction_store.mark_completed(claimed, now=callback_time)
        self.secret_provider.delete(claimed.code_verifier_ref)
        self.secret_provider.delete(claimed.client_id_ref)
        return OAuthCompletionV1(
            transaction_id=claimed.transaction_id,
            tenant_id=claimed.tenant_id,
            connection_id=claimed.connection_id,
            connector_id=claimed.connector_id,
            status=_STATUS_COMPLETED,
            access_token_ref=access_ref,
            refresh_token_ref=refresh_ref,
            granted_scopes=tuple(granted_scopes),
            token_type=token_type,
            token_expires_at=_iso(
                callback_time + timedelta(seconds=expires_in)
            ),
            completed_at=_iso(callback_time),
        )


__all__ = [
    "OAUTH_COMPLETION_SCHEMA_VERSION",
    "OAUTH_START_SCHEMA_VERSION",
    "OAUTH_TOKEN_EXCHANGE_REQUEST_SCHEMA_VERSION",
    "OAUTH_TRANSACTION_SCHEMA_VERSION",
    "OAuthAuthorizationStartV1",
    "OAuthCompletionV1",
    "OAuthPkceCoordinator",
    "OAuthTokenExchangeRequestV1",
    "OAuthTransactionV1",
    "SQLiteOAuthTransactionStore",
]
