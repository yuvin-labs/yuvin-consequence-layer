"""Strict, portable contracts for Consequence Passport v2.

This module deliberately contains no signing capability and no database access.
It defines the bytes that a later, isolated issuer is permitted to sign; callers
must still obtain those bytes from a committed canonical action snapshot.
"""
from __future__ import annotations

import copy
import hashlib
import json
import re
import unicodedata
from dataclasses import dataclass
from typing import Any, Mapping


CONSEQUENCE_PASSPORT_V2_SCHEMA_VERSION = "yuvin.consequence_passport.v2"
CONSEQUENCE_PASSPORT_V2_ENVELOPE_SCHEMA_VERSION = "yuvin.consequence_passport_envelope.v2"
CONSEQUENCE_PASSPORT_V2_CANONICALIZATION = "yuvin.canonical_json.v1"
CONSEQUENCE_PASSPORT_TRUST_BUNDLE_V1_SCHEMA_VERSION = "yuvin.consequence_passport_trust_bundle.v1"

MAX_CONSEQUENCE_PASSPORT_BYTES_V2 = 128 * 1024
MAX_CONSEQUENCE_PASSPORT_DEPTH_V2 = 32
MAX_CONSEQUENCE_PASSPORT_TEXT_V2 = 1024
_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_IDENTIFIER_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._:-]{0,255}$")
_FORBIDDEN_KEY_SKELETONS = frozenset(
    {
        "privatekey",
        "secret",
        "password",
        "apikey",
        "accesskey",
        "authorization",
        "credential",
        "rawcustomerpayload",
        "customertext",
        "customeremail",
    }
)
_SECRET_PREFIXES = ("sk_live_", "sk_test_", "rk_live_", "rk_test_", "bearer ", "basic ")


def _normalized_key(value: Any) -> str:
    text = unicodedata.normalize("NFKC", str(value or "")).strip()
    return "".join(ch for ch in text.lower() if ch.isalnum())


def _safe_text(value: Any, *, reason: str) -> str:
    if not isinstance(value, str):
        raise ValueError(reason)
    normalized = unicodedata.normalize("NFKC", value)
    if normalized != value or len(normalized) > MAX_CONSEQUENCE_PASSPORT_TEXT_V2:
        raise ValueError(reason)
    if any(ord(character) < 32 or ord(character) == 127 for character in normalized):
        raise ValueError(reason)
    if normalized.strip().lower().startswith(_SECRET_PREFIXES):
        raise ValueError("passport_v2.secret_like_value")
    return normalized


def _plain(value: Any, *, depth: int = 0) -> Any:
    if depth > MAX_CONSEQUENCE_PASSPORT_DEPTH_V2:
        raise ValueError("passport_v2.payload_too_deep")
    if value is None or isinstance(value, bool) or isinstance(value, int):
        return value
    if isinstance(value, float):
        raise ValueError("passport_v2.float_not_allowed")
    if isinstance(value, str):
        return _safe_text(value, reason="passport_v2.text_invalid")
    if isinstance(value, Mapping):
        result: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError("passport_v2.key_type_invalid")
            normalized = _safe_text(key, reason="passport_v2.key_invalid")
            if not normalized or normalized in result or unicodedata.normalize("NFKC", normalized) != normalized:
                raise ValueError("passport_v2.duplicate_key")
            if _normalized_key(normalized) in _FORBIDDEN_KEY_SKELETONS:
                raise ValueError("passport_v2.forbidden_field")
            result[normalized] = _plain(item, depth=depth + 1)
        return result
    if isinstance(value, (list, tuple)):
        return [_plain(item, depth=depth + 1) for item in value]
    raise ValueError("passport_v2.value_type_invalid")


def canonical_consequence_passport_json_v2(value: Any) -> str:
    """Return the single JSON representation used for Passport v2 hashes."""

    return json.dumps(
        _plain(value),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )


def canonical_consequence_passport_bytes_v2(value: Any) -> bytes:
    return canonical_consequence_passport_json_v2(value).encode("utf-8")


def sha256_consequence_passport_value_v2(value: Any) -> str:
    return "sha256:" + hashlib.sha256(canonical_consequence_passport_bytes_v2(value)).hexdigest()


def _duplicate_rejecting_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    seen: set[str] = set()
    for key, value in pairs:
        if not isinstance(key, str):
            raise ValueError("passport_v2.key_type_invalid")
        normalized = unicodedata.normalize("NFKC", key)
        if normalized in seen or normalized != key:
            raise ValueError("passport_v2.duplicate_key")
        seen.add(normalized)
        result[key] = value
    return result


def decode_consequence_passport_json_v2(raw: bytes | str) -> dict[str, Any]:
    """Decode untrusted JSON while rejecting duplicate keys and secret-like data."""

    raw_bytes = raw.encode("utf-8") if isinstance(raw, str) else bytes(raw or b"")
    if len(raw_bytes) > MAX_CONSEQUENCE_PASSPORT_BYTES_V2:
        raise ValueError("passport_v2.payload_too_large")
    try:
        decoded = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("passport_v2.invalid_utf8") from exc
    try:
        value = json.loads(
            decoded,
            object_pairs_hook=_duplicate_rejecting_object,
            parse_float=lambda _value: (_ for _ in ()).throw(ValueError("passport_v2.float_not_allowed")),
            parse_constant=lambda _value: (_ for _ in ()).throw(ValueError("passport_v2.nonfinite_number")),
        )
    except ValueError:
        raise
    except json.JSONDecodeError as exc:
        raise ValueError("passport_v2.invalid_json") from exc
    if not isinstance(value, Mapping):
        raise ValueError("passport_v2.payload_mapping_required")
    # Canonicalization walks the complete tree, enforcing depth, text and key rules.
    canonical_consequence_passport_json_v2(value)
    return dict(value)


def _profile_material(profile: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "profile_id": profile.get("profile_id"),
        "revision_id": profile.get("revision_id"),
        "public_requirements": profile.get("public_requirements"),
    }


def compute_consequence_assurance_profile_hash_v2(profile: Mapping[str, Any]) -> str:
    return sha256_consequence_passport_value_v2(_profile_material(profile))


_SECTION_NAMES = (
    "issuer",
    "subject",
    "contract",
    "assurance_profile",
    "proposal_guard",
    "evidence",
    "authority",
    "reservation",
    "execution",
    "reality",
    "obligations",
    "transition_chain",
    "privacy",
    "issuance",
)


def compute_consequence_passport_section_hashes_v2(payload: Mapping[str, Any]) -> dict[str, str]:
    return {
        section: sha256_consequence_passport_value_v2(payload.get(section))
        for section in _SECTION_NAMES
    }


def compute_consequence_passport_transition_chain_hash_v2(
    transition_chain: Any,
) -> str:
    return sha256_consequence_passport_value_v2(transition_chain)


def compute_consequence_passport_id_v2(payload: Mapping[str, Any]) -> str:
    material = dict(payload)
    material.pop("passport_id", None)
    material.pop("payload_hash", None)
    return "ycp2_" + sha256_consequence_passport_value_v2(material)[7:39]


def compute_consequence_passport_payload_hash_v2(payload: Mapping[str, Any]) -> str:
    material = dict(payload)
    material.pop("payload_hash", None)
    return sha256_consequence_passport_value_v2(material)


@dataclass(frozen=True)
class ConsequencePassportSemanticResultV2:
    """Secret-free outcome returned by the shared semantic validator."""

    valid: bool
    reason_codes: tuple[str, ...] = ()
    passport_id: str = ""
    action_id: str = ""
    state_version: int | None = None


@dataclass(frozen=True)
class ConsequencePassportPayloadV2:
    """A payload that has passed the one shared v2 semantic validator."""

    _payload: Mapping[str, Any]

    @classmethod
    def from_mapping(cls, payload: Mapping[str, Any]) -> "ConsequencePassportPayloadV2":
        from yuvin.kernel.consequence_passport_validation_v2 import (
            validate_consequence_passport_payload_v2,
        )

        result = validate_consequence_passport_payload_v2(payload)
        if not result.valid:
            # Prefer the causal semantic error over a derived hash mismatch so
            # trusted assemblers can correct the field rather than chase hashes.
            reason = next(
                (
                    item
                    for item in result.reason_codes
                    if not item.startswith(
                        (
                            "passport_v2.section_hash_",
                            "passport_v2.transition.chain_hash_",
                            "passport_v2.passport_id_",
                            "passport_v2.payload_hash_",
                        )
                    )
                ),
                result.reason_codes[0] if result.reason_codes else "passport_v2.invalid",
            )
            raise ValueError(reason)
        return cls(copy.deepcopy(dict(payload)))

    def to_dict(self) -> dict[str, Any]:
        return copy.deepcopy(dict(self._payload))


@dataclass(frozen=True)
class ConsequencePassportEnvelopeV2:
    """Strict envelope shape; cryptographic verification is implemented separately."""

    _envelope: Mapping[str, Any]

    @classmethod
    def from_mapping(cls, envelope: Mapping[str, Any]) -> "ConsequencePassportEnvelopeV2":
        if not isinstance(envelope, Mapping):
            raise ValueError("passport_v2.envelope.mapping_required")
        try:
            canonical_consequence_passport_json_v2(envelope)
        except ValueError as exc:
            raise ValueError(str(exc)) from exc
        required = {
            "schema_version",
            "canonicalization",
            "envelope_id",
            "payload",
            "payload_hash",
            "signature",
            "signer",
            "trust_bundle",
        }
        if set(envelope) != required:
            raise ValueError("passport_v2.envelope.fields_invalid")
        if envelope.get("schema_version") != CONSEQUENCE_PASSPORT_V2_ENVELOPE_SCHEMA_VERSION:
            raise ValueError("passport_v2.envelope.schema_version_invalid")
        if envelope.get("canonicalization") != CONSEQUENCE_PASSPORT_V2_CANONICALIZATION:
            raise ValueError("passport_v2.envelope.canonicalization_invalid")
        if not _identifier_valid(envelope.get("envelope_id")):
            raise ValueError("passport_v2.envelope.envelope_id_invalid")
        if not isinstance(envelope.get("payload"), Mapping):
            raise ValueError("passport_v2.envelope.payload_mapping_required")
        ConsequencePassportPayloadV2.from_mapping(envelope["payload"])
        # The envelope binds the payload's declared v2 payload hash, whose
        # definition intentionally excludes the payload's self-referential
        # ``payload_hash`` field.  This must match the signer and independent
        # verifier rather than hashing the full embedded mapping a second,
        # incompatible way.
        if envelope.get("payload_hash") != envelope["payload"].get("payload_hash"):
            raise ValueError("passport_v2.envelope.payload_hash_mismatch")
        signature = envelope.get("signature")
        signer = envelope.get("signer")
        trust_bundle = envelope.get("trust_bundle")
        if not isinstance(signature, Mapping) or not isinstance(signer, Mapping) or not isinstance(trust_bundle, Mapping):
            raise ValueError("passport_v2.envelope.section_invalid")
        if set(signature) != {"algorithm", "key_id", "value"}:
            raise ValueError("passport_v2.envelope.signature_invalid")
        if signature.get("algorithm") != "Ed25519" or not _identifier_valid(signature.get("key_id")):
            raise ValueError("passport_v2.envelope.signature_invalid")
        if not isinstance(signature.get("value"), str) or not signature.get("value"):
            raise ValueError("passport_v2.envelope.signature_invalid")
        if signer.get("assurance_level") not in {"development", "managed"} or not _identifier_valid(signer.get("provider_class")):
            raise ValueError("passport_v2.envelope.signer_invalid")
        if not _identifier_valid(trust_bundle.get("bundle_id")) or not _identifier_valid(trust_bundle.get("version")):
            raise ValueError("passport_v2.envelope.trust_bundle_invalid")
        return cls(copy.deepcopy(dict(envelope)))

    def to_dict(self) -> dict[str, Any]:
        return copy.deepcopy(dict(self._envelope))


@dataclass(frozen=True)
class ConsequencePassportTrustKeyV1:
    key_id: str
    algorithm: str
    public_key: str
    assurance_level: str
    status: str

    def __post_init__(self) -> None:
        if not _identifier_valid(self.key_id) or self.algorithm != "Ed25519":
            raise ValueError("passport_v2.trust_key_invalid")
        if self.assurance_level not in {"development", "managed"} or self.status not in {"active", "retired", "revoked"}:
            raise ValueError("passport_v2.trust_key_invalid")
        if not isinstance(self.public_key, str) or not self.public_key:
            raise ValueError("passport_v2.trust_key_invalid")

    def to_dict(self) -> dict[str, str]:
        return {
            "key_id": self.key_id,
            "algorithm": self.algorithm,
            "public_key": self.public_key,
            "assurance_level": self.assurance_level,
            "status": self.status,
        }


@dataclass(frozen=True)
class ConsequencePassportTrustBundleV1:
    bundle_id: str
    version: str
    issuer_namespace: str
    environment: str
    keys: tuple[ConsequencePassportTrustKeyV1, ...]
    schema_version: str = CONSEQUENCE_PASSPORT_TRUST_BUNDLE_V1_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.schema_version != CONSEQUENCE_PASSPORT_TRUST_BUNDLE_V1_SCHEMA_VERSION:
            raise ValueError("passport_v2.trust_bundle_schema_invalid")
        if not all(_identifier_valid(item) for item in (self.bundle_id, self.version, self.issuer_namespace, self.environment)):
            raise ValueError("passport_v2.trust_bundle_invalid")
        if not self.keys or len({item.key_id for item in self.keys}) != len(self.keys):
            raise ValueError("passport_v2.trust_bundle_invalid")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "bundle_id": self.bundle_id,
            "version": self.version,
            "issuer_namespace": self.issuer_namespace,
            "environment": self.environment,
            "keys": [item.to_dict() for item in self.keys],
        }


def _identifier_valid(value: Any) -> bool:
    return isinstance(value, str) and bool(_IDENTIFIER_RE.fullmatch(value))


def build_consequence_passport_payload_v2(
    *,
    issuer: Mapping[str, Any],
    subject: Mapping[str, Any],
    contract: Mapping[str, Any],
    assurance_profile: Mapping[str, Any],
    proposal_guard: Mapping[str, Any],
    evidence: Mapping[str, Any],
    authority: Mapping[str, Any],
    reservation: Mapping[str, Any],
    execution: Mapping[str, Any],
    reality: Mapping[str, Any],
    obligations: Mapping[str, Any],
    transition_chain: list[Mapping[str, Any]] | tuple[Mapping[str, Any], ...],
    privacy: Mapping[str, Any],
    issuance: Mapping[str, Any],
) -> dict[str, Any]:
    """Assemble a validated v2 payload from trusted snapshot sections.

    This is a pure formatter for the future canonical snapshot assembler.  It
    must not be exposed as an action issuance API: no signer lives here.
    """

    profile = copy.deepcopy(dict(assurance_profile))
    supplied_profile_hash = profile.get("profile_hash")
    computed_profile_hash = compute_consequence_assurance_profile_hash_v2(profile)
    if supplied_profile_hash not in (None, "", computed_profile_hash):
        raise ValueError("passport_v2.profile.hash_mismatch")
    profile["profile_hash"] = computed_profile_hash
    payload: dict[str, Any] = {
        "schema_version": CONSEQUENCE_PASSPORT_V2_SCHEMA_VERSION,
        "canonicalization": CONSEQUENCE_PASSPORT_V2_CANONICALIZATION,
        "issuer": copy.deepcopy(dict(issuer)),
        "subject": copy.deepcopy(dict(subject)),
        "contract": copy.deepcopy(dict(contract)),
        "assurance_profile": profile,
        "proposal_guard": copy.deepcopy(dict(proposal_guard)),
        "evidence": copy.deepcopy(dict(evidence)),
        "authority": copy.deepcopy(dict(authority)),
        "reservation": copy.deepcopy(dict(reservation)),
        "execution": copy.deepcopy(dict(execution)),
        "reality": copy.deepcopy(dict(reality)),
        "obligations": copy.deepcopy(dict(obligations)),
        "transition_chain": [copy.deepcopy(dict(item)) for item in transition_chain],
        "privacy": copy.deepcopy(dict(privacy)),
        "issuance": copy.deepcopy(dict(issuance)),
    }
    payload["transition_chain_hash"] = compute_consequence_passport_transition_chain_hash_v2(payload["transition_chain"])
    payload["section_hashes"] = compute_consequence_passport_section_hashes_v2(payload)
    payload["passport_id"] = compute_consequence_passport_id_v2(payload)
    payload["payload_hash"] = compute_consequence_passport_payload_hash_v2(payload)
    return ConsequencePassportPayloadV2.from_mapping(payload).to_dict()


__all__ = [
    "CONSEQUENCE_PASSPORT_TRUST_BUNDLE_V1_SCHEMA_VERSION",
    "CONSEQUENCE_PASSPORT_V2_CANONICALIZATION",
    "CONSEQUENCE_PASSPORT_V2_ENVELOPE_SCHEMA_VERSION",
    "CONSEQUENCE_PASSPORT_V2_SCHEMA_VERSION",
    "ConsequencePassportEnvelopeV2",
    "ConsequencePassportPayloadV2",
    "ConsequencePassportSemanticResultV2",
    "ConsequencePassportTrustBundleV1",
    "ConsequencePassportTrustKeyV1",
    "build_consequence_passport_payload_v2",
    "canonical_consequence_passport_bytes_v2",
    "canonical_consequence_passport_json_v2",
    "compute_consequence_assurance_profile_hash_v2",
    "compute_consequence_passport_id_v2",
    "compute_consequence_passport_payload_hash_v2",
    "compute_consequence_passport_section_hashes_v2",
    "compute_consequence_passport_transition_chain_hash_v2",
    "decode_consequence_passport_json_v2",
    "sha256_consequence_passport_value_v2",
]
