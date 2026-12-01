"""Verify a Consequence Passport v2 against independently supplied trust.

This package intentionally has no dependency on the Yuvin service container,
database, dashboard, or web framework.  It reads an envelope and a separately
selected trust bundle, then delegates the exact cryptographic and semantic
checks to the shared Passport v2 verifier.  The envelope is never allowed to
supply its own public key or trust root.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Mapping, Sequence

from yuvin.kernel.consequence_passport_contracts_v2 import (
    decode_consequence_passport_json_v2,
)
from yuvin.kernel.consequence_passport_signing_v2 import (
    ConsequencePassportTrustBundleV2,
    ConsequencePassportVerificationResultV2,
    verify_consequence_passport_envelope_v2,
)


_UNKNOWN_RESULT = {
    "valid": False,
    "signature_valid": False,
    "semantics_valid": False,
    "trust_valid": False,
    "assurance_level": "unknown",
    "passport_id": "",
    "action_id": "",
    "state_version": None,
    "key_id": "",
    "trust_bundle_id": "",
    "reason_codes": [],
    "warnings": [],
}


def _failure(reason_code: str) -> dict[str, Any]:
    """Return a stable, secret-free failure result without exception details."""

    result = dict(_UNKNOWN_RESULT)
    result["reason_codes"] = [reason_code]
    return result


def _result_mapping(
    result: ConsequencePassportVerificationResultV2,
) -> dict[str, Any]:
    return {
        "valid": result.valid,
        "signature_valid": result.signature_valid,
        "semantics_valid": result.semantics_valid,
        "trust_valid": result.trust_valid,
        "assurance_level": result.assurance_level,
        "passport_id": result.passport_id,
        "action_id": result.action_id,
        "state_version": result.state_version,
        "key_id": result.key_id,
        "trust_bundle_id": result.trust_bundle_id,
        "reason_codes": list(result.reason_codes),
        "warnings": list(result.warnings),
    }


def _read_json(path: str, *, kind: str) -> Mapping[str, Any] | dict[str, Any]:
    try:
        raw = Path(path).read_bytes()
    except FileNotFoundError as exc:
        raise ValueError(f"passport_v2.cli.{kind}_file_not_found") from exc
    except (OSError, ValueError) as exc:
        raise ValueError(f"passport_v2.cli.{kind}_file_unreadable") from exc
    try:
        return decode_consequence_passport_json_v2(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"passport_v2.cli.{kind}_json_invalid") from exc


def verify_files(*, passport_path: str, trust_bundle_path: str) -> dict[str, Any]:
    """Verify two file paths without exposing their content or paths in output."""

    try:
        envelope = _read_json(passport_path, kind="passport")
    except ValueError as exc:
        return _failure(str(exc))
    try:
        trust_mapping = _read_json(trust_bundle_path, kind="trust_bundle")
        trust_bundle = ConsequencePassportTrustBundleV2.from_mapping(trust_mapping)
    except (TypeError, ValueError):
        return _failure("passport_v2.cli.trust_bundle_invalid")
    return _result_mapping(
        verify_consequence_passport_envelope_v2(
            envelope,
            pinned_trust_bundle=trust_bundle,
        )
    )


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(add_help=False, exit_on_error=False)
    parser.add_argument("command", nargs="?")
    parser.add_argument("--passport")
    parser.add_argument("--trust-bundle")
    parser.add_argument("--help", action="store_true")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Write one JSON result to stdout and return zero only for valid proof."""

    parser = _parser()
    try:
        arguments, extras = parser.parse_known_args(argv)
    except (argparse.ArgumentError, SystemExit):
        result = _failure("passport_v2.cli.arguments_invalid")
    else:
        if arguments.help or extras or arguments.command != "verify":
            result = _failure("passport_v2.cli.arguments_invalid")
        elif not arguments.passport or not arguments.trust_bundle:
            result = _failure("passport_v2.cli.passport_and_trust_bundle_required")
        else:
            result = verify_files(
                passport_path=arguments.passport,
                trust_bundle_path=arguments.trust_bundle,
            )
    sys.stdout.write(json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n")
    return 0 if result["valid"] is True else 1


if __name__ == "__main__":  # pragma: no cover - exercised through python -m
    raise SystemExit(main())
