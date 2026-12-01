"""Isolated Ed25519 signing and pinned-trust verification for Passport v2.

This module deliberately has no database, HTTP, filesystem, or KMS access.
It is the narrow cryptographic boundary used by a future issuer worker after
that worker has constructed a :class:`ConsequencePassportPayloadV2` from a
committed canonical snapshot.  It does *not* accept arbitrary mappings for
issuance, and an envelope never supplies its own trust root.

The only concrete signer here is explicitly development-only and ephemeral.
Production managed signing, key persistence, rotation operations, and trust
bundle publication are separate product work; callers must not mistake this
development signer for a production key-management implementation.
"""
from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Mapping, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from yuvin.kernel.consequence_passport_contracts_v2 import (
    CONSEQUENCE_PASSPORT_TRUST_BUNDLE_V1_SCHEMA_VERSION,
    CONSEQUENCE_PASSPORT_V2_CANONICALIZATION,
    CONSEQUENCE_PASSPORT_V2_ENVELOPE_SCHEMA_VERSION,
    ConsequencePassportPayloadV2,
    canonical_consequence_passport_bytes_v2,
    canonical_consequence_passport_json_v2,
    compute_consequence_passport_payload_hash_v2,
)
from yuvin.kernel.consequence_passport_validation_v2 import (
    validate_consequence_passport_payload_v2,
)


_IDENTIFIER_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._:-]{0,255}$")
_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_ENVELOPE_FIELDS = frozenset(
    {
        "schema_version",
        "canonicalization",
        "envelope_id",
        "payload",
        "payload_hash",
        "signature",
        "signer",
        "trust_bundle",
    }
)
_TRUST_BUNDLE_FIELDS = frozenset(
    {
        "schema_version",
        "bundle_id",
        "version",
        "issuer_namespace",
        "environment",
        "keys",
    }
)
_TRUST_KEY_FIELDS = frozenset(
    {
        "key_id",
        "algorithm",
        "public_key",
        "assurance_level",
        "status",
        "valid_from",
        "valid_until",
        "retired_at",
        "revoked_at",
    }
)


def _identifier(value: Any, reason: str) -> str:
    if not isinstance(value, str) or not _IDENTIFIER_RE.fullmatch(value):
        raise ValueError(reason)
    return value


def _timestamp(value: Any, reason: str) -> datetime:
    if not isinstance(value, str):
        raise ValueError(reason)
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(reason) from exc
    if parsed.tzinfo is None:
        raise ValueError(reason)
    return parsed.astimezone(timezone.utc)


def _optional_timestamp(value: Any, reason: str) -> datetime | None:
    if value is None:
        return None
    return _timestamp(value, reason)


def _b64url_encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _b64url_decode(value: Any, reason: str) -> bytes:
    if not isinstance(value, str) or not value or not _B64URL_RE.fullmatch(value):
        raise ValueError(reason)
    try:
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (ValueError, UnicodeEncodeError) as exc:
        raise ValueError(reason) from exc


def _now(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(timezone.utc)
    if value.tzinfo is None:
        raise ValueError("passport_v2.verification.now_timezone_required")
    return value.astimezone(timezone.utc)


@dataclass(frozen=True)
class ConsequencePassportTrustKeyV2:
    """A single externally pinned Ed25519 verification key.

    `active` keys may verify current passports. `retired` keys may verify only
    passports whose signed issuance timestamp predates retirement. `revoked`
    keys are never accepted, including for historical material, until an
    explicit future archival policy exists.
    """

    key_id: str
    algorithm: str
    public_key: str
    assurance_level: str
    status: str
    valid_from: str
    valid_until: str | None = None
    retired_at: str | None = None
    revoked_at: str | None = None

    def __post_init__(self) -> None:
        _identifier(self.key_id, "passport_v2.trust_key.invalid")
        if self.algorithm != "Ed25519":
            raise ValueError("passport_v2.trust_key.invalid")
        if self.assurance_level not in {"development", "managed"}:
            raise ValueError("passport_v2.trust_key.invalid")
        if self.status not in {"active", "retired", "revoked"}:
            raise ValueError("passport_v2.trust_key.invalid")
        public_bytes = _b64url_decode(self.public_key, "passport_v2.trust_key.invalid")
        if len(public_bytes) != 32:
            raise ValueError("passport_v2.trust_key.invalid")
        try:
            Ed25519PublicKey.from_public_bytes(public_bytes)
        except ValueError as exc:
            raise ValueError("passport_v2.trust_key.invalid") from exc
        valid_from = _timestamp(self.valid_from, "passport_v2.trust_key.invalid")
        valid_until = _optional_timestamp(
            self.valid_until, "passport_v2.trust_key.invalid"
        )
        retired_at = _optional_timestamp(
            self.retired_at, "passport_v2.trust_key.invalid"
        )
        revoked_at = _optional_timestamp(
            self.revoked_at, "passport_v2.trust_key.invalid"
        )
        if valid_until is not None and valid_until < valid_from:
            raise ValueError("passport_v2.trust_key.invalid")
        if self.status == "active" and (retired_at is not None or revoked_at is not None):
            raise ValueError("passport_v2.trust_key.invalid")
        if self.status == "retired" and (retired_at is None or revoked_at is not None):
            raise ValueError("passport_v2.trust_key.invalid")
        if self.status == "revoked" and revoked_at is None:
            raise ValueError("passport_v2.trust_key.invalid")
        if retired_at is not None and retired_at < valid_from:
            raise ValueError("passport_v2.trust_key.invalid")
        if revoked_at is not None and revoked_at < valid_from:
            raise ValueError("passport_v2.trust_key.invalid")

    def public_key_bytes(self) -> bytes:
        return _b64url_decode(self.public_key, "passport_v2.trust_key.invalid")

    def valid_from_at(self) -> datetime:
        return _timestamp(self.valid_from, "passport_v2.trust_key.invalid")

    def valid_until_at(self) -> datetime | None:
        return _optional_timestamp(self.valid_until, "passport_v2.trust_key.invalid")

    def retired_at_time(self) -> datetime | None:
        return _optional_timestamp(self.retired_at, "passport_v2.trust_key.invalid")

    def to_dict(self) -> dict[str, Any]:
        return {
            "key_id": self.key_id,
            "algorithm": self.algorithm,
            "public_key": self.public_key,
            "assurance_level": self.assurance_level,
            "status": self.status,
            "valid_from": self.valid_from,
            "valid_until": self.valid_until,
            "retired_at": self.retired_at,
            "revoked_at": self.revoked_at,
        }


@dataclass(frozen=True)
class ConsequencePassportTrustBundleV2:
    """Pinned external trust metadata. It is never sourced from an envelope."""

    bundle_id: str
    version: str
    issuer_namespace: str
    environment: str
    keys: tuple[ConsequencePassportTrustKeyV2, ...]
    schema_version: str = CONSEQUENCE_PASSPORT_TRUST_BUNDLE_V1_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.schema_version != CONSEQUENCE_PASSPORT_TRUST_BUNDLE_V1_SCHEMA_VERSION:
            raise ValueError("passport_v2.trust_bundle.invalid")
        for value in (
            self.bundle_id,
            self.version,
            self.issuer_namespace,
            self.environment,
        ):
            _identifier(value, "passport_v2.trust_bundle.invalid")
        if not self.keys or any(
            not isinstance(key, ConsequencePassportTrustKeyV2) for key in self.keys
        ):
            raise ValueError("passport_v2.trust_bundle.invalid")
        if len({key.key_id for key in self.keys}) != len(self.keys):
            raise ValueError("passport_v2.trust_bundle.invalid")

    @classmethod
    def from_mapping(
        cls, bundle: Mapping[str, Any]
    ) -> "ConsequencePassportTrustBundleV2":
        if not isinstance(bundle, Mapping) or set(bundle) != _TRUST_BUNDLE_FIELDS:
            raise ValueError("passport_v2.trust_bundle.invalid")
        keys = bundle.get("keys")
        if not isinstance(keys, list):
            raise ValueError("passport_v2.trust_bundle.invalid")
        parsed_keys: list[ConsequencePassportTrustKeyV2] = []
        for item in keys:
            if not isinstance(item, Mapping) or set(item) != _TRUST_KEY_FIELDS:
                raise ValueError("passport_v2.trust_bundle.invalid")
            parsed_keys.append(
                ConsequencePassportTrustKeyV2(
                    key_id=item.get("key_id"),
                    algorithm=item.get("algorithm"),
                    public_key=item.get("public_key"),
                    assurance_level=item.get("assurance_level"),
                    status=item.get("status"),
                    valid_from=item.get("valid_from"),
                    valid_until=item.get("valid_until"),
                    retired_at=item.get("retired_at"),
                    revoked_at=item.get("revoked_at"),
                )
            )
        return cls(
            schema_version=bundle.get("schema_version"),
            bundle_id=bundle.get("bundle_id"),
            version=bundle.get("version"),
            issuer_namespace=bundle.get("issuer_namespace"),
            environment=bundle.get("environment"),
            keys=tuple(parsed_keys),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "bundle_id": self.bundle_id,
            "version": self.version,
            "issuer_namespace": self.issuer_namespace,
            "environment": self.environment,
            "keys": [key.to_dict() for key in self.keys],
        }

    def key(self, key_id: str) -> ConsequencePassportTrustKeyV2 | None:
        return next((key for key in self.keys if key.key_id == key_id), None)


class ConsequencePassportSignerV2(Protocol):
    """Narrow signer interface for the isolated issuer worker only."""

    algorithm: str
    key_id: str
    assurance_level: str
    provider_class: str

    def sign_canonical_payload(self, payload_bytes: bytes) -> bytes:
        """Sign already canonical Passport v2 payload bytes."""

    def public_key_b64url(self) -> str:
        """Return the corresponding public key for local trust provisioning."""


class DevelopmentEd25519PassportSignerV2:
    """Ephemeral, in-memory signer for tests and explicitly development-only use.

    This class never loads a private key from disk and never serializes one.
    It exists so the complete v2 envelope and independent verifier can be
    exercised before a managed KMS/HSM adapter is introduced.
    """

    algorithm = "Ed25519"
    assurance_level = "development"
    provider_class = "in_memory_development"

    def __init__(
        self,
        *,
        key_id: str,
        private_key: Ed25519PrivateKey | None = None,
    ) -> None:
        self.key_id = _identifier(key_id, "passport_v2.development_signer.invalid")
        if private_key is not None and not isinstance(private_key, Ed25519PrivateKey):
            raise TypeError("passport_v2.development_signer.private_key_invalid")
        self._private_key = private_key or Ed25519PrivateKey.generate()

    def sign_canonical_payload(self, payload_bytes: bytes) -> bytes:
        if not isinstance(payload_bytes, bytes) or not payload_bytes:
            raise ValueError("passport_v2.development_signer.payload_invalid")
        return self._private_key.sign(payload_bytes)

    def public_key_b64url(self) -> str:
        public = self._private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return _b64url_encode(public)


@dataclass(frozen=True)
class ConsequencePassportVerificationResultV2:
    """Secret-free, structured verifier outcome; callers must use `valid`."""

    valid: bool
    signature_valid: bool
    semantics_valid: bool
    trust_valid: bool
    assurance_level: str
    passport_id: str = ""
    action_id: str = ""
    state_version: int | None = None
    key_id: str = ""
    trust_bundle_id: str = ""
    reason_codes: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()


def _bundle(value: ConsequencePassportTrustBundleV2 | Mapping[str, Any]) -> ConsequencePassportTrustBundleV2:
    if isinstance(value, ConsequencePassportTrustBundleV2):
        return value
    if isinstance(value, Mapping):
        return ConsequencePassportTrustBundleV2.from_mapping(value)
    raise ValueError("passport_v2.trust_bundle.invalid")


def _payload_issuance_time(payload: Mapping[str, Any]) -> datetime:
    issuance = payload.get("issuance")
    if not isinstance(issuance, Mapping):
        raise ValueError("passport_v2.verification.issuance_time_invalid")
    return _timestamp(
        issuance.get("issued_at"), "passport_v2.verification.issuance_time_invalid"
    )


def _verification_key_reason(
    key: ConsequencePassportTrustKeyV2,
    *,
    issuance_time: datetime,
    now: datetime,
) -> str | None:
    if key.status == "revoked":
        return "passport_v2.verification.key_revoked"
    if issuance_time < key.valid_from_at():
        return "passport_v2.verification.key_not_valid_at_issuance"
    valid_until = key.valid_until_at()
    if valid_until is not None and issuance_time > valid_until:
        return "passport_v2.verification.key_expired_at_issuance"
    if key.status == "retired":
        retired_at = key.retired_at_time()
        if retired_at is None or issuance_time > retired_at:
            return "passport_v2.verification.key_retired_before_issuance"
        return None
    if now < key.valid_from_at():
        return "passport_v2.verification.key_not_yet_active"
    if valid_until is not None and now > valid_until:
        return "passport_v2.verification.key_expired"
    return None


def _envelope_id(*, payload_hash: str, key_id: str, signature: str) -> str:
    material = {
        "payload_hash": payload_hash,
        "key_id": key_id,
        "signature": signature,
    }
    return "yce2_" + hashlib.sha256(
        canonical_consequence_passport_bytes_v2(material)
    ).hexdigest()[:32]


def _validated_payload_or_raise(payload: ConsequencePassportPayloadV2) -> dict[str, Any]:
    if not isinstance(payload, ConsequencePassportPayloadV2):
        raise TypeError("passport_v2.issuance.validated_payload_required")
    material = payload.to_dict()
    result = validate_consequence_passport_payload_v2(material)
    if result.valid:
        return material
    derived_prefixes = (
        "passport_v2.section_hash_",
        "passport_v2.transition.chain_hash_",
        "passport_v2.passport_id_",
        "passport_v2.payload_hash_",
    )
    reason = next(
        (code for code in result.reason_codes if not code.startswith(derived_prefixes)),
        result.reason_codes[0] if result.reason_codes else "passport_v2.issuance.invalid_payload",
    )
    raise ValueError(reason)


def _assert_signer_matches_active_bundle(
    *,
    signer: ConsequencePassportSignerV2,
    bundle: ConsequencePassportTrustBundleV2,
    payload: Mapping[str, Any],
    now: datetime,
) -> None:
    if (
        signer.algorithm != "Ed25519"
        or signer.assurance_level != "development"
        or signer.provider_class != "in_memory_development"
    ):
        raise ValueError("passport_v2.issuance.development_signer_required")
    _identifier(signer.key_id, "passport_v2.issuance.signer_invalid")
    _identifier(signer.provider_class, "passport_v2.issuance.signer_invalid")
    issuer = payload.get("issuer")
    if not isinstance(issuer, Mapping) or (
        issuer.get("namespace") != bundle.issuer_namespace
        or issuer.get("environment") != bundle.environment
        or issuer.get("assurance_level") != signer.assurance_level
    ):
        raise ValueError("passport_v2.issuance.trust_scope_mismatch")
    trusted_key = bundle.key(signer.key_id)
    if trusted_key is None:
        raise ValueError("passport_v2.issuance.signing_key_unknown")
    if trusted_key.status != "active":
        raise ValueError("passport_v2.issuance.signing_key_not_active")
    if trusted_key.assurance_level != signer.assurance_level:
        raise ValueError("passport_v2.issuance.signing_key_assurance_mismatch")
    if trusted_key.public_key != signer.public_key_b64url():
        raise ValueError("passport_v2.issuance.signing_key_mismatch")
    issuance_time = _payload_issuance_time(payload)
    key_reason = _verification_key_reason(
        trusted_key, issuance_time=issuance_time, now=now
    )
    if key_reason is not None:
        raise ValueError(key_reason.replace("verification", "issuance"))


def issue_consequence_passport_envelope_v2(
    *,
    payload: ConsequencePassportPayloadV2,
    signer: ConsequencePassportSignerV2,
    pinned_trust_bundle: ConsequencePassportTrustBundleV2 | Mapping[str, Any],
    now: datetime | None = None,
) -> dict[str, Any]:
    """Sign one already validated payload and self-verify against pinned trust.

    This is deliberately not a product action API. A future issuer accepts an
    action ID/version, loads a canonical snapshot, constructs the typed payload,
    and calls this narrow routine. Mapping input is rejected so HTTP, MCP, or a
    connector cannot ask the signer to attest arbitrary JSON.
    """

    current_time = _now(now)
    material = _validated_payload_or_raise(payload)
    bundle = _bundle(pinned_trust_bundle)
    _assert_signer_matches_active_bundle(
        signer=signer, bundle=bundle, payload=material, now=current_time
    )
    payload_bytes = canonical_consequence_passport_bytes_v2(material)
    signature = _b64url_encode(signer.sign_canonical_payload(payload_bytes))
    if len(_b64url_decode(signature, "passport_v2.issuance.signature_invalid")) != 64:
        raise ValueError("passport_v2.issuance.signature_invalid")
    payload_hash = compute_consequence_passport_payload_hash_v2(material)
    envelope = {
        "schema_version": CONSEQUENCE_PASSPORT_V2_ENVELOPE_SCHEMA_VERSION,
        "canonicalization": CONSEQUENCE_PASSPORT_V2_CANONICALIZATION,
        "envelope_id": _envelope_id(
            payload_hash=payload_hash, key_id=signer.key_id, signature=signature
        ),
        "payload": material,
        "payload_hash": payload_hash,
        "signature": {
            "algorithm": "Ed25519",
            "key_id": signer.key_id,
            "value": signature,
        },
        "signer": {
            "assurance_level": signer.assurance_level,
            "provider_class": signer.provider_class,
        },
        "trust_bundle": {"bundle_id": bundle.bundle_id, "version": bundle.version},
    }
    self_verification = verify_consequence_passport_envelope_v2(
        envelope, pinned_trust_bundle=bundle, now=current_time
    )
    if not self_verification.valid:
        raise RuntimeError("passport_v2.issuance.self_verification_failed")
    return envelope


def _strict_envelope(value: Any) -> Mapping[str, Any]:
    if not isinstance(value, Mapping) or set(value) != _ENVELOPE_FIELDS:
        raise ValueError("passport_v2.verification.envelope_invalid")
    canonical_consequence_passport_json_v2(value)
    if value.get("schema_version") != CONSEQUENCE_PASSPORT_V2_ENVELOPE_SCHEMA_VERSION:
        raise ValueError("passport_v2.verification.envelope_invalid")
    if value.get("canonicalization") != CONSEQUENCE_PASSPORT_V2_CANONICALIZATION:
        raise ValueError("passport_v2.verification.envelope_invalid")
    _identifier(value.get("envelope_id"), "passport_v2.verification.envelope_invalid")
    if not isinstance(value.get("payload"), Mapping):
        raise ValueError("passport_v2.verification.envelope_invalid")
    if not isinstance(value.get("payload_hash"), str) or not _SHA256_RE.fullmatch(value["payload_hash"]):
        raise ValueError("passport_v2.verification.envelope_invalid")
    signature = value.get("signature")
    signer = value.get("signer")
    trust_ref = value.get("trust_bundle")
    if not isinstance(signature, Mapping) or set(signature) != {"algorithm", "key_id", "value"}:
        raise ValueError("passport_v2.verification.envelope_invalid")
    if signature.get("algorithm") != "Ed25519":
        raise ValueError("passport_v2.verification.envelope_invalid")
    _identifier(signature.get("key_id"), "passport_v2.verification.envelope_invalid")
    signature_bytes = _b64url_decode(
        signature.get("value"), "passport_v2.verification.envelope_invalid"
    )
    if len(signature_bytes) != 64:
        raise ValueError("passport_v2.verification.envelope_invalid")
    if not isinstance(signer, Mapping) or set(signer) != {"assurance_level", "provider_class"}:
        raise ValueError("passport_v2.verification.envelope_invalid")
    if signer.get("assurance_level") not in {"development", "managed"}:
        raise ValueError("passport_v2.verification.envelope_invalid")
    _identifier(signer.get("provider_class"), "passport_v2.verification.envelope_invalid")
    if not isinstance(trust_ref, Mapping) or set(trust_ref) != {"bundle_id", "version"}:
        raise ValueError("passport_v2.verification.envelope_invalid")
    _identifier(trust_ref.get("bundle_id"), "passport_v2.verification.envelope_invalid")
    _identifier(trust_ref.get("version"), "passport_v2.verification.envelope_invalid")
    return value


def _identity_from_payload(payload: Any) -> tuple[str, str, int | None, str]:
    if not isinstance(payload, Mapping):
        return "", "", None, "unknown"
    subject = payload.get("subject")
    issuer = payload.get("issuer")
    if not isinstance(subject, Mapping):
        subject = {}
    if not isinstance(issuer, Mapping):
        issuer = {}
    version = subject.get("state_version")
    return (
        str(payload.get("passport_id") or ""),
        str(subject.get("action_id") or ""),
        version if isinstance(version, int) and not isinstance(version, bool) else None,
        issuer.get("assurance_level")
        if issuer.get("assurance_level") in {"development", "managed"}
        else "unknown",
    )


def verify_consequence_passport_envelope_v2(
    envelope: Any,
    *,
    pinned_trust_bundle: ConsequencePassportTrustBundleV2 | Mapping[str, Any],
    now: datetime | None = None,
) -> ConsequencePassportVerificationResultV2:
    """Verify a Passport v2 envelope with independently supplied pinned trust.

    This public verifier never falls back to an embedded public key, returns a
    structured non-secret result on every failure, and reuses the exact shared
    semantic validator that runs before signing.
    """

    try:
        current_time = _now(now)
    except ValueError as exc:
        return ConsequencePassportVerificationResultV2(
            valid=False,
            signature_valid=False,
            semantics_valid=False,
            trust_valid=False,
            assurance_level="unknown",
            reason_codes=(str(exc),),
        )
    try:
        bundle = _bundle(pinned_trust_bundle)
    except (TypeError, ValueError):
        return ConsequencePassportVerificationResultV2(
            valid=False,
            signature_valid=False,
            semantics_valid=False,
            trust_valid=False,
            assurance_level="unknown",
            reason_codes=("passport_v2.verification.trust_bundle_invalid",),
        )
    try:
        parsed = _strict_envelope(envelope)
    except (TypeError, ValueError):
        return ConsequencePassportVerificationResultV2(
            valid=False,
            signature_valid=False,
            semantics_valid=False,
            trust_valid=False,
            assurance_level="unknown",
            trust_bundle_id=bundle.bundle_id,
            reason_codes=("passport_v2.verification.envelope_invalid",),
        )

    payload = parsed["payload"]
    passport_id, action_id, state_version, assurance_level = _identity_from_payload(payload)
    signature = parsed["signature"]
    key_id = signature["key_id"]
    reasons: list[str] = []
    expected_envelope_id = _envelope_id(
        payload_hash=parsed["payload_hash"],
        key_id=key_id,
        signature=signature["value"],
    )
    envelope_id_valid = parsed["envelope_id"] == expected_envelope_id
    if not envelope_id_valid:
        reasons.append("passport_v2.verification.envelope_id_mismatch")
    expected_payload_hash = compute_consequence_passport_payload_hash_v2(payload)
    payload_hash_matches = parsed["payload_hash"] == expected_payload_hash
    if not payload_hash_matches:
        reasons.append("passport_v2.verification.payload_hash_mismatch")
    semantic = validate_consequence_passport_payload_v2(payload)
    if not semantic.valid:
        reasons.extend(code for code in semantic.reason_codes if code not in reasons)

    trust_valid = True
    trust_ref = parsed["trust_bundle"]
    issuer = payload.get("issuer") if isinstance(payload, Mapping) else None
    if (
        trust_ref["bundle_id"] != bundle.bundle_id
        or trust_ref["version"] != bundle.version
        or not isinstance(issuer, Mapping)
        or issuer.get("namespace") != bundle.issuer_namespace
        or issuer.get("environment") != bundle.environment
    ):
        trust_valid = False
        reasons.append("passport_v2.verification.trust_bundle_mismatch")
    key = bundle.key(key_id)
    if key is None:
        trust_valid = False
        reasons.append("passport_v2.verification.key_unknown")
    elif key.assurance_level != parsed["signer"]["assurance_level"] or key.assurance_level != assurance_level:
        trust_valid = False
        reasons.append("passport_v2.verification.signer_assurance_mismatch")
    elif (
        parsed["signer"]["assurance_level"] == "development"
        and parsed["signer"]["provider_class"] != "in_memory_development"
    ):
        trust_valid = False
        reasons.append("passport_v2.verification.signer_provider_class_mismatch")
    else:
        try:
            issuance_time = _payload_issuance_time(payload)
            key_reason = _verification_key_reason(
                key, issuance_time=issuance_time, now=current_time
            )
        except ValueError:
            key_reason = "passport_v2.verification.issuance_time_invalid"
        if key_reason is not None:
            trust_valid = False
            reasons.append(key_reason)

    signature_valid = False
    if trust_valid and key is not None and payload_hash_matches:
        try:
            Ed25519PublicKey.from_public_bytes(key.public_key_bytes()).verify(
                _b64url_decode(signature["value"], "passport_v2.verification.signature_invalid"),
                canonical_consequence_passport_bytes_v2(payload),
            )
            signature_valid = True
        except (InvalidSignature, ValueError):
            reasons.append("passport_v2.verification.signature_invalid")

    return ConsequencePassportVerificationResultV2(
        valid=signature_valid and semantic.valid and trust_valid and envelope_id_valid,
        signature_valid=signature_valid,
        semantics_valid=semantic.valid,
        trust_valid=trust_valid,
        assurance_level=assurance_level,
        passport_id=passport_id,
        action_id=action_id,
        state_version=state_version,
        key_id=key_id,
        trust_bundle_id=bundle.bundle_id,
        reason_codes=tuple(reasons),
    )


__all__ = [
    "ConsequencePassportSignerV2",
    "ConsequencePassportTrustBundleV2",
    "ConsequencePassportTrustKeyV2",
    "ConsequencePassportVerificationResultV2",
    "DevelopmentEd25519PassportSignerV2",
    "issue_consequence_passport_envelope_v2",
    "verify_consequence_passport_envelope_v2",
]
