from __future__ import annotations

import json
from pathlib import Path


SCHEMA_DIRECTORY = Path("yuvin/connectors/schemas")


def _load(name: str) -> dict[str, object]:
    return json.loads((SCHEMA_DIRECTORY / name).read_text(encoding="utf-8"))


def test_payload_schema_declares_the_v2_version_and_exact_transport_shape():
    from yuvin.kernel.consequence_passport_contracts_v2 import (
        CONSEQUENCE_PASSPORT_V2_CANONICALIZATION,
        CONSEQUENCE_PASSPORT_V2_SCHEMA_VERSION,
    )

    schema = _load("consequence_passport_v2.schema.json")

    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["properties"]["schema_version"]["const"] == CONSEQUENCE_PASSPORT_V2_SCHEMA_VERSION
    assert schema["properties"]["canonicalization"]["const"] == CONSEQUENCE_PASSPORT_V2_CANONICALIZATION
    assert schema["additionalProperties"] is False
    assert set(schema["required"]) == {
        "schema_version", "canonicalization", "passport_id", "payload_hash",
        "section_hashes", "transition_chain_hash", "issuer", "subject", "contract",
        "assurance_profile", "proposal_guard", "evidence", "authority", "reservation",
        "execution", "reality", "obligations", "transition_chain", "privacy", "issuance",
    }
    assert schema["properties"]["transition_chain"]["type"] == "array"
    assert schema["properties"]["subject"]["type"] == "object"
    assert "not a replacement" in schema["$comment"]


def test_envelope_schema_declares_the_v2_version_and_carries_only_transport_fields():
    from yuvin.kernel.consequence_passport_contracts_v2 import (
        CONSEQUENCE_PASSPORT_V2_CANONICALIZATION,
        CONSEQUENCE_PASSPORT_V2_ENVELOPE_SCHEMA_VERSION,
    )

    schema = _load("consequence_passport_envelope_v2.schema.json")

    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["properties"]["schema_version"]["const"] == CONSEQUENCE_PASSPORT_V2_ENVELOPE_SCHEMA_VERSION
    assert schema["properties"]["canonicalization"]["const"] == CONSEQUENCE_PASSPORT_V2_CANONICALIZATION
    assert schema["additionalProperties"] is False
    assert set(schema["required"]) == {
        "schema_version", "canonicalization", "envelope_id", "payload", "payload_hash",
        "signature", "signer", "trust_bundle",
    }
    assert schema["properties"]["payload"]["$ref"] == "consequence_passport_v2.schema.json"
    assert schema["properties"]["signature"]["required"] == ["algorithm", "key_id", "value"]
    assert "not a replacement" in schema["$comment"]
