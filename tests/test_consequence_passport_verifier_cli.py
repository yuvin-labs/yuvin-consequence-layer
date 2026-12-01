from __future__ import annotations

import json
import os
import subprocess
import sys
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from pathlib import Path

from tests.test_consequence_passport_contracts_v2 import valid_payload


_REPOSITORY_ROOT = Path(__file__).resolve().parents[1]


def _recompute_integrity(payload: dict[str, object]) -> None:
    from yuvin.kernel.consequence_passport_contracts_v2 import (
        compute_consequence_passport_id_v2,
        compute_consequence_passport_payload_hash_v2,
        compute_consequence_passport_section_hashes_v2,
        compute_consequence_passport_transition_chain_hash_v2,
    )

    payload["transition_chain_hash"] = compute_consequence_passport_transition_chain_hash_v2(
        payload["transition_chain"]
    )
    payload["section_hashes"] = compute_consequence_passport_section_hashes_v2(payload)
    payload["passport_id"] = compute_consequence_passport_id_v2(payload)
    payload["payload_hash"] = compute_consequence_passport_payload_hash_v2(payload)


def _envelope_and_bundle() -> tuple[dict[str, object], dict[str, object]]:
    from yuvin.kernel.consequence_passport_contracts_v2 import (
        ConsequencePassportPayloadV2,
    )
    from yuvin.kernel.consequence_passport_signing_v2 import (
        ConsequencePassportTrustBundleV2,
        ConsequencePassportTrustKeyV2,
        DevelopmentEd25519PassportSignerV2,
        issue_consequence_passport_envelope_v2,
    )

    signer = DevelopmentEd25519PassportSignerV2(key_id="passport-cli-test-key")
    payload = valid_payload()
    payload["issuance"]["issued_at"] = datetime.now(timezone.utc).isoformat()
    _recompute_integrity(payload)
    trust_bundle = ConsequencePassportTrustBundleV2(
        bundle_id="yuvin-cli-test-bundle",
        version="v1",
        issuer_namespace="yuvin.test",
        environment="test",
        keys=(
            ConsequencePassportTrustKeyV2(
                key_id=signer.key_id,
                algorithm="Ed25519",
                public_key=signer.public_key_b64url(),
                assurance_level="development",
                status="active",
                valid_from=(datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat(),
            ),
        ),
    )
    envelope = issue_consequence_passport_envelope_v2(
        payload=ConsequencePassportPayloadV2.from_mapping(payload),
        signer=signer,
        pinned_trust_bundle=trust_bundle,
    )
    return envelope, trust_bundle.to_dict()


def _run_cli(*arguments: str) -> subprocess.CompletedProcess[str]:
    environment = os.environ.copy()
    current_path = environment.get("PYTHONPATH", "")
    environment["PYTHONPATH"] = os.pathsep.join(
        item for item in (str(_REPOSITORY_ROOT), current_path) if item
    )
    return subprocess.run(
        [sys.executable, "-m", "yuvin_passport", *arguments],
        cwd=_REPOSITORY_ROOT,
        env=environment,
        capture_output=True,
        check=False,
        text=True,
    )


def _write_json(path: Path, value: object) -> None:
    path.write_text(json.dumps(value), encoding="utf-8")


def test_standalone_cli_verifies_valid_passport_against_separate_pinned_bundle(tmp_path):
    envelope, trust_bundle = _envelope_and_bundle()
    passport_path = tmp_path / "passport.json"
    trust_path = tmp_path / "pinned-trust.json"
    _write_json(passport_path, envelope)
    _write_json(trust_path, trust_bundle)

    completed = _run_cli(
        "verify", "--passport", str(passport_path), "--trust-bundle", str(trust_path)
    )

    assert completed.returncode == 0
    assert completed.stderr == ""
    result = json.loads(completed.stdout)
    assert result["valid"] is True
    assert result["trust_valid"] is True
    assert result["signature_valid"] is True
    assert result["trust_bundle_id"] == "yuvin-cli-test-bundle"


def test_standalone_cli_rejects_tampered_or_embedded_trust_material(tmp_path):
    envelope, trust_bundle = _envelope_and_bundle()
    tampered = deepcopy(envelope)
    tampered["payload"]["proposal_guard"]["authorized"] = False
    tampered["trust_bundle"]["public_key"] = "not-a-trust-root"
    passport_path = tmp_path / "tampered-passport.json"
    trust_path = tmp_path / "pinned-trust.json"
    _write_json(passport_path, tampered)
    _write_json(trust_path, trust_bundle)

    completed = _run_cli(
        "verify", "--passport", str(passport_path), "--trust-bundle", str(trust_path)
    )

    assert completed.returncode != 0
    result = json.loads(completed.stdout)
    assert result["valid"] is False
    assert "passport_v2.verification.envelope_invalid" in result["reason_codes"]
    assert "not-a-trust-root" not in completed.stdout


def test_standalone_cli_returns_json_and_nonzero_for_missing_passport_or_bundle(tmp_path):
    envelope, trust_bundle = _envelope_and_bundle()
    present_passport = tmp_path / "present-passport.json"
    present_bundle = tmp_path / "present-bundle.json"
    _write_json(present_passport, envelope)
    _write_json(present_bundle, trust_bundle)

    missing_passport = _run_cli(
        "verify", "--passport", str(tmp_path / "missing-passport.json"), "--trust-bundle", str(present_bundle)
    )
    missing_bundle = _run_cli(
        "verify", "--passport", str(present_passport), "--trust-bundle", str(tmp_path / "missing-bundle.json")
    )

    passport_result = json.loads(missing_passport.stdout)
    bundle_result = json.loads(missing_bundle.stdout)
    assert missing_passport.returncode != 0
    assert passport_result["reason_codes"] == ["passport_v2.cli.passport_file_not_found"]
    assert missing_bundle.returncode != 0
    assert bundle_result["reason_codes"] == ["passport_v2.cli.trust_bundle_invalid"]
