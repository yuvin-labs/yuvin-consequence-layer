from __future__ import annotations

import base64
import gc
import hashlib
import json
import os
import sqlite3
import subprocess
from contextlib import closing
from pathlib import Path

import pytest
from nacl.public import PrivateKey
from typer.testing import CliRunner


_NOW = "2026-08-20T00:00:00Z"
_IDENTITY_FIELDS = {
    "tenant_id": "tenant-a",
    "action_id": "action-valid",
    "process_id": "process-1",
    "proposal_id": "proposal-1",
    "action_type": "github.issue.create",
    "requested_by_principal_id": "principal-1",
    "scope_id": "scope-1",
    "target_hash": "sha256:" + "1" * 64,
    "parameters_hash": "sha256:" + "2" * 64,
    "intent_fingerprint": "sha256:" + "3" * 64,
    "parent_action_id": "",
    "action_relationship": "primary",
    "schema_version": "yuvin.action_lifecycle.v2",
}
_CHAIN = (
    ("PROPOSED", "EVIDENCE_VERIFIED", ("evidence_decision",)),
    ("EVIDENCE_VERIFIED", "PENDING_APPROVAL", ("approval_request", "evidence_decision")),
    ("PENDING_APPROVAL", "AUTHORIZED", ("authority_decision", "policy_snapshot")),
    ("AUTHORIZED", "RESERVED", ("effect_reservation", "semantic_lock_reservation")),
    ("RESERVED", "EXECUTING", ("connector_attempt",)),
    ("EXECUTING", "READBACK_PENDING", ("connector_observation", "readback_plan")),
    ("READBACK_PENDING", "VERIFIED", ("readback_decision",)),
)


def _write_x25519_keypair(tmp_path: Path) -> tuple[Path, Path]:
    tmp_path.mkdir(parents=True, exist_ok=True)
    private_key = PrivateKey.generate()
    public_path = tmp_path / "recipient-public.key"
    private_path = tmp_path / "recipient-private.key"
    public_path.write_bytes(base64.b64encode(bytes(private_key.public_key)))
    private_path.write_bytes(base64.b64encode(bytes(private_key)))
    return public_path, private_path


def _ensure_x25519_keypair(tmp_path: Path) -> tuple[Path, Path]:
    public_path = tmp_path / "recipient-public.key"
    private_path = tmp_path / "recipient-private.key"
    if public_path.is_file() and private_path.is_file():
        return public_path, private_path
    return _write_x25519_keypair(tmp_path)


def _make_directory_link_or_skip(link: Path, target: Path) -> None:
    try:
        link.symlink_to(target, target_is_directory=True)
        return
    except (NotImplementedError, OSError) as symlink_error:
        if os.name == "nt" and target.exists():
            result = subprocess.run(
                ["cmd.exe", "/d", "/c", "mklink", "/J", str(link), str(target)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            if result.returncode == 0:
                return
        pytest.skip(f"directory links unavailable: {type(symlink_error).__name__}")


def _artifact(kind: str, *, index: int, effect_bound: bool = False) -> dict[str, str]:
    return {
        "tenant_id": "tenant-a",
        "kind": kind,
        "artifact_id": f"artifact-{index}-{kind}",
        "subject_action_id": "action-valid",
        "subject_effect_id": "effect-1" if effect_bound else "",
        "source_system": "github" if effect_bound else "",
        "content_sha256": "sha256:" + f"{index:x}"[-1] * 64,
        "schema_version": "yuvin.action_lifecycle.v2",
    }


def _create_exportable_action_database(
    path: Path,
    *,
    invalid_kind: str = "unknown_state",
    include_invalid: bool = True,
) -> None:
    with closing(sqlite3.connect(path)) as connection, connection:
        connection.executescript(
            """
            CREATE TABLE action_records_v2 (
                tenant_id TEXT NOT NULL,
                action_id TEXT NOT NULL,
                identity_json TEXT NOT NULL,
                state TEXT NOT NULL,
                state_version INTEGER NOT NULL,
                last_transition_id TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                schema_version TEXT NOT NULL,
                PRIMARY KEY (tenant_id, action_id)
            );
            CREATE TABLE action_creation_commands_v2 (
                tenant_id TEXT NOT NULL,
                command_id TEXT NOT NULL,
                action_id TEXT NOT NULL,
                command_fingerprint TEXT NOT NULL,
                event_id TEXT NOT NULL,
                receipt_id TEXT NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY (tenant_id, command_id)
            );
            CREATE TABLE action_transitions_v2 (
                tenant_id TEXT NOT NULL,
                transition_id TEXT NOT NULL,
                action_id TEXT NOT NULL,
                from_state TEXT NOT NULL,
                to_state TEXT NOT NULL,
                expected_state_version INTEGER NOT NULL,
                state_version INTEGER NOT NULL,
                command_id TEXT NOT NULL,
                command_actor_principal_id TEXT NOT NULL,
                reason_code TEXT NOT NULL,
                evidence_refs_json TEXT NOT NULL,
                event_id TEXT NOT NULL,
                receipt_id TEXT NOT NULL,
                created_at TEXT NOT NULL,
                schema_version TEXT NOT NULL,
                PRIMARY KEY (tenant_id, transition_id)
            );
            """
        )
        connection.execute(
            "INSERT INTO action_records_v2 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "tenant-a",
                "action-valid",
                json.dumps(_IDENTITY_FIELDS, sort_keys=True),
                "VERIFIED",
                8,
                "transition-8",
                _NOW,
                _NOW,
                "yuvin.action_lifecycle.v2",
            ),
        )
        connection.execute(
            "INSERT INTO action_creation_commands_v2 VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                "tenant-a",
                "create-valid",
                "action-valid",
                "sha256:" + "4" * 64,
                "event-create-valid",
                "receipt-create-valid",
                _NOW,
            ),
        )
        for offset, (source, target, kinds) in enumerate(_CHAIN, start=2):
            refs = [
                _artifact(
                    kind,
                    index=offset * 10 + index,
                    effect_bound=target == "VERIFIED" and kind == "readback_decision",
                )
                for index, kind in enumerate(kinds, start=1)
            ]
            connection.execute(
                "INSERT INTO action_transitions_v2 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    "tenant-a",
                    f"transition-{offset}",
                    "action-valid",
                    source,
                    target,
                    offset - 1,
                    offset,
                    f"transition-command-{offset}",
                    "principal-operator",
                    "fixture_transition",
                    json.dumps(refs, sort_keys=True),
                    f"event-{offset}",
                    f"receipt-{offset}",
                    _NOW,
                    "yuvin.action_lifecycle.v2",
                ),
            )

        if not include_invalid:
            return
        invalid_identity = dict(_IDENTITY_FIELDS)
        invalid_identity["action_id"] = "action-invalid"
        if invalid_kind == "unknown_identity_field":
            invalid_identity["credential"] = "must-not-escape"
        invalid_state = "MAGIC" if invalid_kind == "unknown_state" else "VERIFIED"
        connection.execute(
            "INSERT INTO action_records_v2 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "tenant-a",
                "action-invalid",
                json.dumps(invalid_identity, sort_keys=True),
                invalid_state,
                1,
                "",
                _NOW,
                _NOW,
                "yuvin.action_lifecycle.v2",
            ),
        )


def _add_second_valid_action(
    database: Path,
    *,
    reused_identifier_kind: str = "",
) -> None:
    with sqlite3.connect(database) as connection:
        connection.row_factory = sqlite3.Row
        source_record = connection.execute(
            "SELECT * FROM action_records_v2 WHERE action_id = 'action-valid'"
        ).fetchone()
        source_creation = connection.execute(
            "SELECT * FROM action_creation_commands_v2 WHERE action_id = 'action-valid' "
            "ORDER BY command_id LIMIT 1"
        ).fetchone()
        source_transitions = connection.execute(
            "SELECT * FROM action_transitions_v2 WHERE action_id = 'action-valid' "
            "ORDER BY state_version"
        ).fetchall()

        identity = json.loads(source_record["identity_json"])
        identity["action_id"] = "action-second"
        last_transition_id = f"transition-second-{source_record['state_version']}"
        connection.execute(
            "INSERT INTO action_records_v2 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "tenant-a",
                "action-second",
                json.dumps(identity, sort_keys=True),
                source_record["state"],
                source_record["state_version"],
                last_transition_id,
                source_record["created_at"],
                source_record["updated_at"],
                source_record["schema_version"],
            ),
        )
        connection.execute(
            "INSERT INTO action_creation_commands_v2 VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                "tenant-a",
                "create-second",
                "action-second",
                "sha256:" + "6" * 64,
                "event-second-create",
                "receipt-second-create",
                source_creation["created_at"],
            ),
        )
        for transition in source_transitions:
            refs = json.loads(transition["evidence_refs_json"])
            for index, ref in enumerate(refs):
                ref["artifact_id"] = f"second-{transition['state_version']}-{index}"
                ref["subject_action_id"] = "action-second"
            command_id = f"second-command-{transition['state_version']}"
            event_id = f"second-event-{transition['state_version']}"
            receipt_id = f"second-receipt-{transition['state_version']}"
            if transition["state_version"] == 2:
                if reused_identifier_kind == "command_id":
                    command_id = transition["command_id"]
                elif reused_identifier_kind == "event_id":
                    event_id = transition["event_id"]
                elif reused_identifier_kind == "receipt_id":
                    receipt_id = transition["receipt_id"]
            connection.execute(
                "INSERT INTO action_transitions_v2 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    "tenant-a",
                    f"transition-second-{transition['state_version']}",
                    "action-second",
                    transition["from_state"],
                    transition["to_state"],
                    transition["expected_state_version"],
                    transition["state_version"],
                    command_id,
                    transition["command_actor_principal_id"],
                    transition["reason_code"],
                    json.dumps(refs, sort_keys=True),
                    event_id,
                    receipt_id,
                    transition["created_at"],
                    transition["schema_version"],
                ),
            )


def _export_fixture(
    tmp_path: Path,
    *,
    invalid_kind: str = "unknown_state",
    include_invalid: bool = True,
) -> tuple[Path, Path]:
    from yuvin.state_migration import export_legacy_state_root

    source = tmp_path / "source"
    source.mkdir()
    database = source / "action_state.sqlite3"
    _create_exportable_action_database(
        database,
        invalid_kind=invalid_kind,
        include_invalid=include_invalid,
    )
    export_root = tmp_path / "exports"
    public_key, private_key = _write_x25519_keypair(tmp_path)
    export_legacy_state_root(
        source,
        export_root=export_root,
        command_id="backup-1",
        recipient_public_key_file=public_key,
    )
    return export_root / "backup-1" / "manifest.json", database


def _recipient_private_key_for_manifest(manifest: Path) -> Path:
    for parent in (manifest.parent, *manifest.parents):
        candidate = parent / "recipient-private.key"
        if candidate.is_file():
            return candidate
    raise AssertionError("sealed fixture private key missing")


def _tree_file_snapshot(root: Path) -> dict[str, bytes]:
    return {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def _rewrite_encrypted_index(manifest: Path, rewrite) -> None:
    """Create an authenticated but semantically invalid index for boundary tests."""

    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from nacl.public import SealedBox

    private_key = PrivateKey(
        base64.b64decode(_recipient_private_key_for_manifest(manifest).read_bytes())
    )
    outer = json.loads(manifest.read_text("utf-8"))
    content_key = SealedBox(private_key).decrypt(
        base64.b64decode(outer["wrapped_content_key"])
    )
    payload_id = outer["encrypted_index_payload_id"]
    payload_path = manifest.parent / "payloads" / f"{payload_id}.bin"
    ciphertext = payload_path.read_bytes()
    associated_data = b"yuvin.state_backup.v2\x00backup-1\x00" + payload_id.encode("ascii")
    plaintext = AESGCM(content_key).decrypt(
        ciphertext[:12],
        ciphertext[12:],
        associated_data,
    )
    rewritten = rewrite(json.loads(plaintext))
    if not isinstance(rewritten, bytes):
        rewritten = json.dumps(
            rewritten,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    nonce = os.urandom(12)
    ciphertext = nonce + AESGCM(content_key).encrypt(
        nonce,
        rewritten,
        associated_data,
    )
    payload_path.write_bytes(ciphertext)
    record = next(item for item in outer["payloads"] if item["payload_id"] == payload_id)
    record["ciphertext_sha256"] = "sha256:" + hashlib.sha256(ciphertext).hexdigest()
    record["ciphertext_byte_count"] = len(ciphertext)
    manifest_bytes = json.dumps(
        outer,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    manifest.write_bytes(manifest_bytes)
    marker_path = manifest.parent / "complete.json"
    marker = json.loads(marker_path.read_text("utf-8"))
    marker["manifest_sha256"] = "sha256:" + hashlib.sha256(manifest_bytes).hexdigest()
    marker["ciphertext_total_bytes"] = sum(
        item["ciphertext_byte_count"] for item in outer["payloads"]
    )
    marker_path.write_text(
        json.dumps(marker, sort_keys=True, separators=(",", ":")),
        encoding="utf-8",
    )


def test_export_publishes_only_ciphertext_and_hides_source_paths(tmp_path):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from nacl.public import SealedBox

    from yuvin.state_migration import export_legacy_state_root
    from yuvin.state_root_classifier import classify_state_root

    source = tmp_path / "source"
    nested = source / "nested"
    nested.mkdir(parents=True)
    database = source / "action_state.sqlite3"
    database.write_bytes(b"sqlite-super-secret-source-bytes")
    private_file = nested / "operator-private-token.txt"
    private_file.write_bytes(b"operator-super-secret-source-bytes")
    public_key, private_key = _write_x25519_keypair(tmp_path)
    before = {path: path.read_bytes() for path in (database, private_file)}
    observation_hash = classify_state_root(source).observation_hash

    receipt = export_legacy_state_root(
        source,
        export_root=tmp_path / "exports",
        command_id="backup-1",
        recipient_public_key_file=public_key,
        expected_observation_hash=observation_hash,
    )

    bundle = tmp_path / "exports" / "backup-1"
    outer = json.loads((bundle / "manifest.json").read_text("utf-8"))
    published_bytes = b"".join(
        path.read_bytes() for path in sorted(bundle.rglob("*")) if path.is_file()
    )
    encoded_outer = json.dumps(outer, sort_keys=True)
    assert outer["schema_version"] == "yuvin.state_backup.v2"
    assert set(outer) == {
        "schema_version",
        "command_id",
        "created_at_utc",
        "recipient_public_key_fingerprint",
        "wrapped_content_key",
        "payloads",
        "encrypted_index_payload_id",
        "source_mutation_count",
    }
    assert receipt["schema_version"] == "yuvin.state_backup_receipt.v2"
    assert receipt["source_mutation_count"] == 0
    assert receipt["complete_export"] is True
    assert receipt["manifest_file_name"] == "manifest.json"
    assert json.loads((bundle / "complete.json").read_text("utf-8")) == receipt
    assert b"sqlite-super-secret-source-bytes" not in published_bytes
    assert b"operator-super-secret-source-bytes" not in published_bytes
    assert "action_state.sqlite3" not in encoded_outer
    assert "operator-private-token.txt" not in encoded_outer
    assert {path: path.read_bytes() for path in before} == before
    for payload_record in outer["payloads"]:
        assert set(payload_record) == {
            "payload_id",
            "ciphertext_sha256",
            "ciphertext_byte_count",
        }
        ciphertext = (
            bundle
            / "payloads"
            / f"{payload_record['payload_id']}.bin"
        ).read_bytes()
        assert payload_record["ciphertext_byte_count"] == len(ciphertext)
        assert payload_record["ciphertext_sha256"] == (
            "sha256:" + hashlib.sha256(ciphertext).hexdigest()
        )

    content_key = SealedBox(
        PrivateKey(base64.b64decode(private_key.read_bytes(), validate=True))
    ).decrypt(base64.b64decode(outer["wrapped_content_key"], validate=True))
    index_id = outer["encrypted_index_payload_id"]
    index_ciphertext = (bundle / "payloads" / f"{index_id}.bin").read_bytes()
    index_plaintext = AESGCM(content_key).decrypt(
        index_ciphertext[:12],
        index_ciphertext[12:],
        b"yuvin.state_backup.v2\x00backup-1\x00" + index_id.encode("ascii"),
    )
    index = json.loads(index_plaintext)
    assert index["schema_version"] == "yuvin.state_backup_index.v2"
    assert [item["relative_path"] for item in index["files"]] == [
        "action_state.sqlite3",
        "nested/operator-private-token.txt",
    ]


def test_export_rejects_bad_recipient_before_source_open(tmp_path, monkeypatch):
    import yuvin.state_migration as state_migration

    source = tmp_path / "source"
    source.mkdir()
    (source / "action_state.sqlite3").write_bytes(b"must-not-be-opened")
    bad_key = tmp_path / "bad-public.key"
    bad_key.write_text("not-canonical-base64", encoding="ascii")
    opened: list[Path] = []
    real_open = state_migration._open_regular_readonly

    def record_source_open(path):
        candidate = Path(path)
        if candidate == source / "action_state.sqlite3":
            opened.append(candidate)
        return real_open(path)

    monkeypatch.setattr(state_migration, "_open_regular_readonly", record_source_open)
    with pytest.raises(
        state_migration.YuvinStateMigrationError,
        match="recipient_key_invalid",
    ):
        state_migration.export_legacy_state_root(
            source,
            export_root=tmp_path / "exports",
            command_id="backup-1",
            recipient_public_key_file=bad_key,
        )

    assert opened == []
    assert not (tmp_path / "exports").exists()
    assert not (tmp_path / "exports").exists()


def test_export_rejects_low_order_recipient_before_source_open(tmp_path, monkeypatch):
    import yuvin.state_migration as state_migration

    source = tmp_path / "source"
    source.mkdir()
    source_file = source / "action_state.sqlite3"
    source_file.write_bytes(b"must-not-be-opened")
    low_order_key = tmp_path / "low-order-public.key"
    low_order_key.write_bytes(base64.b64encode(b"\x00" * 32))
    opened: list[Path] = []
    real_open = state_migration._open_regular_readonly

    def record_source_open(path):
        candidate = Path(path)
        if candidate == source_file:
            opened.append(candidate)
        return real_open(path)

    monkeypatch.setattr(state_migration, "_open_regular_readonly", record_source_open)
    with pytest.raises(
        state_migration.YuvinStateMigrationError,
        match="recipient_key_invalid",
    ):
        state_migration.export_legacy_state_root(
            source,
            export_root=tmp_path / "exports",
            command_id="backup-1",
            recipient_public_key_file=low_order_key,
        )

    assert opened == []


def test_export_rejects_oversized_source_payload_before_body_hash(
    tmp_path,
    monkeypatch,
):
    import yuvin.state_migration as state_migration

    source = tmp_path / "source"
    source.mkdir()
    oversized = source / "action_state.sqlite3"
    with oversized.open("wb") as stream:
        stream.truncate(state_migration._MAX_SEALED_PAYLOAD_PLAINTEXT_BYTES + 1)
    public_key, _private_key = _write_x25519_keypair(tmp_path)
    real_hash = state_migration._hash_regular_file

    def reject_oversized_hash(path, *args, **kwargs):
        if Path(path) == oversized:
            raise AssertionError("oversized source body was hashed")
        return real_hash(path, *args, **kwargs)

    monkeypatch.setattr(state_migration, "_hash_regular_file", reject_oversized_hash)
    with pytest.raises(
        state_migration.YuvinStateMigrationError,
        match="sealed_export_payload_too_large",
    ):
        state_migration.export_legacy_state_root(
            source,
            export_root=tmp_path / "exports",
            command_id="backup-1",
            recipient_public_key_file=public_key,
        )


def test_export_rejects_source_ciphertext_aggregate_before_body_hash(
    tmp_path,
    monkeypatch,
):
    import yuvin.state_migration as state_migration

    source = tmp_path / "source"
    source.mkdir()
    (source / "action_state.sqlite3").write_bytes(b"a" * 40)
    (source / "other.bin").write_bytes(b"b" * 40)
    public_key, _private_key = _write_x25519_keypair(tmp_path)
    monkeypatch.setattr(
        state_migration,
        "_MAX_SEALED_BUNDLE_CIPHERTEXT_BYTES",
        64,
    )
    real_hash = state_migration._hash_regular_file

    def reject_source_hash(path, *args, **kwargs):
        if Path(path).is_relative_to(source):
            raise AssertionError("source body was hashed before aggregate rejection")
        return real_hash(path, *args, **kwargs)

    monkeypatch.setattr(state_migration, "_hash_regular_file", reject_source_hash)
    with pytest.raises(
        state_migration.YuvinStateMigrationError,
        match="sealed_export_bundle_too_large",
    ):
        state_migration.export_legacy_state_root(
            source,
            export_root=tmp_path / "exports",
            command_id="backup-1",
            recipient_public_key_file=public_key,
        )


def test_export_rejects_json_escaped_index_before_source_inventory(
    tmp_path,
    monkeypatch,
):
    import yuvin.state_migration as state_migration

    source = tmp_path / "source"
    source.mkdir()
    for index in range(6):
        name = f"{index:02d}-" + ("é" * 70) + ".bin"
        (source / name).write_bytes(bytes((index,)))
    public_key, _private_key = _write_x25519_keypair(tmp_path)
    monkeypatch.setattr(state_migration, "_MAX_MANIFEST_BYTES", 1_500)
    real_read = state_migration._read_regular_file

    def reject_source_read(path, *, maximum_bytes):
        if Path(path).is_relative_to(source):
            raise AssertionError("source body was read before index-size rejection")
        return real_read(path, maximum_bytes=maximum_bytes)

    def reject_source_inventory(*_args, **_kwargs):
        raise AssertionError("source inventory began before index-size rejection")

    monkeypatch.setattr(state_migration, "_read_regular_file", reject_source_read)
    monkeypatch.setattr(
        state_migration,
        "_capture_tree_inventory",
        reject_source_inventory,
    )
    with pytest.raises(
        state_migration.YuvinStateMigrationError,
        match="sealed_export_index_invalid",
    ):
        state_migration.export_legacy_state_root(
            source,
            export_root=tmp_path / "exports",
            command_id="backup-1",
            recipient_public_key_file=public_key,
        )

    assert not (tmp_path / "exports").exists()


def test_export_preflight_counts_encrypted_index_overhead_in_bundle_limit(
    tmp_path,
    monkeypatch,
):
    import yuvin.state_migration as state_migration

    source = tmp_path / "source"
    source.mkdir()
    relative_path = "action_state.sqlite3"
    (source / relative_path).write_bytes(b"x")
    public_key, _private_key = _write_x25519_keypair(tmp_path)
    projected_index = {
        "schema_version": "yuvin.state_backup_index.v2",
        "command_id": "backup-1",
        "source_observation_hash": "sha256:" + "0" * 64,
        "files": [
            {
                "relative_path": relative_path,
                "plaintext_sha256": "sha256:" + "0" * 64,
                "plaintext_byte_count": 1,
                "payload_id": "0" * 32,
            }
        ],
        "source_mutation_count": 0,
    }
    projected_index_bytes = len(
        json.dumps(
            projected_index,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")
    )
    data_ciphertext_bytes = 1 + 12 + 16
    monkeypatch.setattr(
        state_migration,
        "_MAX_SEALED_BUNDLE_CIPHERTEXT_BYTES",
        data_ciphertext_bytes + projected_index_bytes + 27,
    )

    def reject_source_inventory(*_args, **_kwargs):
        raise AssertionError("source inventory began before aggregate rejection")

    monkeypatch.setattr(
        state_migration,
        "_capture_tree_inventory",
        reject_source_inventory,
    )
    with pytest.raises(
        state_migration.YuvinStateMigrationError,
        match="sealed_export_bundle_too_large",
    ):
        state_migration.export_legacy_state_root(
            source,
            export_root=tmp_path / "exports",
            command_id="backup-1",
            recipient_public_key_file=public_key,
        )

    assert not (tmp_path / "exports").exists()


def test_export_complete_marker_fault_leaves_ciphertext_only(tmp_path, monkeypatch):
    import yuvin.state_migration as state_migration

    source = tmp_path / "source"
    source.mkdir()
    secret = b"post-publication-fault-secret"
    (source / "action_state.sqlite3").write_bytes(secret)
    public_key, _private_key = _write_x25519_keypair(tmp_path)

    def fail_complete_marker(*_args, **_kwargs):
        raise state_migration.YuvinStateMigrationError("export_complete_marker_failed")

    monkeypatch.setattr(
        state_migration,
        "_write_complete_marker_exclusive",
        fail_complete_marker,
        raising=False,
    )
    with pytest.raises(
        state_migration.YuvinStateMigrationError,
        match="export_complete_marker_failed",
    ):
        state_migration.export_legacy_state_root(
            source,
            export_root=tmp_path / "exports",
            command_id="backup-1",
            recipient_public_key_file=public_key,
        )

    bundle = tmp_path / "exports" / "backup-1"
    assert bundle.is_dir()
    assert not (bundle / "complete.json").exists()
    for path in bundle.rglob("*"):
        if path.is_file():
            assert secret not in path.read_bytes()


def test_export_never_promotes_swapped_foreign_directory(tmp_path, monkeypatch):
    import yuvin.state_migration as state_migration

    source = tmp_path / "source"
    source.mkdir()
    secret = b"trusted-export-secret"
    (source / "action_state.sqlite3").write_bytes(secret)
    public_key, _private_key = _write_x25519_keypair(tmp_path)
    export_root = tmp_path / "exports"
    target = export_root / "backup-1"
    displaced = export_root / "displaced-owned-bundle"
    foreign = tmp_path / "foreign"
    foreign.mkdir()
    foreign_payload = foreign / "foreign-plaintext.txt"
    foreign_payload.write_bytes(b"foreign-plaintext")
    real_write = state_migration._CiphertextStage.write_public_bytes
    attempted = False
    swapped = False
    blocked = False

    def swap_final_directory_before_first_payload(stage, path, encoded):
        nonlocal attempted, swapped, blocked
        if not attempted:
            attempted = True
            try:
                target.rename(displaced)
                foreign.rename(target)
                swapped = True
            except PermissionError:
                blocked = True
        return real_write(stage, path, encoded)

    monkeypatch.setattr(
        state_migration._CiphertextStage,
        "write_public_bytes",
        swap_final_directory_before_first_payload,
    )
    if os.name == "nt":
        receipt = state_migration.export_legacy_state_root(
            source,
            export_root=export_root,
            command_id="backup-1",
            recipient_public_key_file=public_key,
        )
        assert receipt["complete_export"] is True
        assert blocked is True
        assert foreign_payload.read_bytes() == b"foreign-plaintext"
        assert not displaced.exists()
    else:
        with pytest.raises(
            state_migration.YuvinStateMigrationError,
            match="export_staging_identity_changed|export_publish_identity_changed",
        ):
            state_migration.export_legacy_state_root(
                source,
                export_root=export_root,
                command_id="backup-1",
                recipient_public_key_file=public_key,
            )
        assert swapped is True
        assert foreign_payload.read_bytes() == b"foreign-plaintext"
        assert secret not in b"".join(
            path.read_bytes() for path in target.rglob("*") if path.is_file()
        )

    assert attempted is True


def test_export_post_marker_identity_failure_leaves_complete_sealed_bundle_displaced(
    tmp_path,
    monkeypatch,
):
    import yuvin.state_migration as state_migration

    source = tmp_path / "source"
    source.mkdir()
    _create_exportable_action_database(
        source / "action_state.sqlite3",
        include_invalid=False,
    )
    secret = b"source-secret-must-stay-encrypted"
    (source / "operator-secret.bin").write_bytes(secret)
    source_before = _tree_file_snapshot(source)
    public_key, private_key = _write_x25519_keypair(tmp_path)
    export_root = tmp_path / "exports"
    target = export_root / "backup-1"
    displaced = export_root / "displaced-complete-bundle"
    foreign = tmp_path / "foreign-after-marker"
    foreign.mkdir()
    (foreign / "foreign-plaintext.txt").write_bytes(b"foreign-plaintext")
    foreign_before = _tree_file_snapshot(foreign)
    real_marker = state_migration._write_complete_marker_exclusive
    swapped = False

    def publish_marker_then_model_posix_swap(bundle, **kwargs):
        nonlocal swapped
        real_marker(bundle, **kwargs)
        # POSIX permits renaming an open directory. Releasing the Windows hold
        # here models that exact post-precheck race deterministically.
        bundle.close_identity_hold()
        target.rename(displaced)
        foreign.rename(target)
        swapped = True

    monkeypatch.setattr(
        state_migration,
        "_write_complete_marker_exclusive",
        publish_marker_then_model_posix_swap,
    )
    with pytest.raises(
        state_migration.YuvinStateMigrationError,
        match="export_publish_identity_changed",
    ):
        state_migration.export_legacy_state_root(
            source,
            export_root=export_root,
            command_id="backup-1",
            recipient_public_key_file=public_key,
        )

    assert swapped is True
    assert _tree_file_snapshot(source) == source_before
    assert _tree_file_snapshot(target) == foreign_before
    assert _tree_file_snapshot(foreign) == {}
    assert json.loads((displaced / "complete.json").read_text("utf-8"))[
        "complete_export"
    ] is True
    assert secret not in b"".join(
        path.read_bytes() for path in displaced.rglob("*") if path.is_file()
    )
    import_receipt = state_migration.import_canonical_state_export(
        displaced / "manifest.json",
        target_state_root=tmp_path / "imported-target",
        command_id="import-1",
        recipient_private_key_file=private_key,
    )
    assert import_receipt["complete_import"] is True
    assert import_receipt["imported_action_count"] == 1
    assert _tree_file_snapshot(target) == foreign_before


def test_state_cli_requires_recipient_key_options_without_profile_migrate(tmp_path):
    from yuvin.cli import app

    runner = CliRunner()
    source = tmp_path / "source"
    source.mkdir()
    (source / "action_state.sqlite3").write_bytes(b"fixture")
    export_without_key = runner.invoke(
        app,
        [
            "state",
            "export",
            "--state-root",
            str(source),
            "--export-root",
            str(tmp_path / "exports"),
            "--command-id",
            "backup-1",
        ],
    )
    import_without_key = runner.invoke(
        app,
        [
            "state",
            "import",
            "--export-manifest",
            str(tmp_path / "manifest.json"),
            "--target-state-root",
            str(tmp_path / "target"),
            "--command-id",
            "import-1",
        ],
    )
    removed = runner.invoke(app, ["profile-migrate"])

    assert export_without_key.exit_code != 0
    assert "--recipient-public-key-file" in export_without_key.output
    assert import_without_key.exit_code != 0
    assert "--recipient-private-key-file" in import_without_key.output
    assert removed.exit_code != 0


def test_state_cli_rejects_raw_v1_import_without_fallback(tmp_path):
    from yuvin.cli import app

    _public_key, private_key = _write_x25519_keypair(tmp_path)
    raw_manifest = tmp_path / "raw-v1" / "manifest.json"
    raw_manifest.parent.mkdir()
    raw_manifest.write_text(
        json.dumps(
            {
                "schema_version": "yuvin.state_backup_manifest.v1",
                "command_id": "backup-1",
                "observation_hash": "sha256:" + "0" * 64,
                "created_at_utc": _NOW,
                "files": [],
                "source_mutation_count": 0,
            }
        ),
        encoding="utf-8",
    )

    result = CliRunner().invoke(
        app,
        [
            "state",
            "import",
            "--export-manifest",
            str(raw_manifest),
            "--target-state-root",
            str(tmp_path / "target"),
            "--command-id",
            "import-1",
            "--recipient-private-key-file",
            str(private_key),
        ],
    )

    assert result.exit_code == 3
    assert '"reason_code": "sealed_state_export_required"' in result.output
    assert not (tmp_path / "target").exists()


def test_sealed_state_product_boundary_requires_keys_rejects_raw_v1_and_hides_plaintext(
    tmp_path,
):
    """Catch a raw compatibility branch, optional key CLI, or public plaintext write."""

    from yuvin.cli import app
    from yuvin.state_migration import (
        YuvinStateMigrationError,
        export_legacy_state_root,
        import_canonical_state_export,
    )

    source = tmp_path / "source"
    source.mkdir()
    _create_exportable_action_database(
        source / "action_state.sqlite3",
        include_invalid=False,
    )
    source_secret = b"sealed-product-boundary-secret"
    source_path = source / "private-state.txt"
    source_path.write_bytes(source_secret)
    public_key, private_key = _write_x25519_keypair(tmp_path)
    receipt = export_legacy_state_root(
        source,
        export_root=tmp_path / "exports",
        command_id="backup-1",
        recipient_public_key_file=public_key,
    )
    bundle = tmp_path / "exports" / "backup-1"
    published_files = [path for path in bundle.rglob("*") if path.is_file()]
    published_bytes = b"".join(path.read_bytes() for path in published_files)
    published_relative_names = [
        path.relative_to(bundle).as_posix() for path in published_files
    ]

    assert receipt["complete_export"] is True
    assert source_secret not in published_bytes
    assert b"private-state.txt" not in published_bytes
    assert all("private-state.txt" not in name for name in published_relative_names)

    raw_manifest = tmp_path / "raw-v1.json"
    raw_manifest.write_text(
        json.dumps(
            {
                "schema_version": "yuvin.state_backup_manifest.v1",
                "command_id": "backup-1",
                "observation_hash": "sha256:" + "0" * 64,
                "created_at_utc": _NOW,
                "files": [],
                "source_mutation_count": 0,
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(
        YuvinStateMigrationError,
        match="^sealed_state_export_required$",
    ):
        import_canonical_state_export(
            raw_manifest,
            target_state_root=tmp_path / "raw-target",
            command_id="import-1",
            recipient_private_key_file=private_key,
        )
    assert not (tmp_path / "raw-target").exists()

    runner = CliRunner()
    export_without_key = runner.invoke(
        app,
        [
            "state",
            "export",
            "--state-root",
            str(source),
            "--export-root",
            str(tmp_path / "unused-exports"),
            "--command-id",
            "backup-2",
        ],
    )
    import_without_key = runner.invoke(
        app,
        [
            "state",
            "import",
            "--export-manifest",
            str(bundle / "manifest.json"),
            "--target-state-root",
            str(tmp_path / "unused-target"),
            "--command-id",
            "import-2",
        ],
    )

    assert export_without_key.exit_code != 0
    assert "--recipient-public-key-file" in export_without_key.output
    assert import_without_key.exit_code != 0
    assert "--recipient-private-key-file" in import_without_key.output


def test_import_decrypts_only_in_memory_and_preserves_verified_v2_record(tmp_path):
    import yuvin.state_migration as state_migration

    manifest_path, _database = _export_fixture(
        tmp_path,
        include_invalid=False,
    )
    private_key = _recipient_private_key_for_manifest(manifest_path)
    target = tmp_path / "target"
    receipt = state_migration.import_canonical_state_export(
        manifest_path,
        target_state_root=target,
        command_id="import-1",
        recipient_private_key_file=private_key,
    )

    assert receipt["complete_import"] is True
    assert receipt["imported_action_count"] == 1
    assert receipt["bundle_schema_version"] == "yuvin.state_backup.v2"
    assert receipt["recipient_public_key_fingerprint"].startswith("sha256:")
    with sqlite3.connect(target / "action_state.sqlite3") as connection:
        assert connection.execute(
            "SELECT state FROM action_records_v2 WHERE action_id = 'action-valid'"
        ).fetchone() == ("VERIFIED",)
    published_bytes = b"".join(
        path.read_bytes()
        for path in manifest_path.parent.rglob("*")
        if path.is_file()
    )
    assert b"action-valid" not in published_bytes


@pytest.mark.parametrize(
    ("mutation", "expected_reason"),
    (
        ("tampered_ciphertext", "sealed_export_ciphertext_integrity_mismatch"),
        ("foreign_payload", "sealed_export_inventory_invalid"),
        ("missing_payload", "sealed_export_inventory_invalid"),
        ("wrong_private_key", "recipient_key_mismatch"),
    ),
)
def test_import_rejects_untrusted_bundle_before_target_claim(
    tmp_path,
    mutation,
    expected_reason,
):
    import yuvin.state_migration as state_migration

    manifest_path, _database = _export_fixture(
        tmp_path,
        include_invalid=False,
    )
    private_key = _recipient_private_key_for_manifest(manifest_path)
    outer = json.loads(manifest_path.read_text("utf-8"))
    first_payload = manifest_path.parent / "payloads" / (
        outer["payloads"][0]["payload_id"] + ".bin"
    )
    if mutation == "tampered_ciphertext":
        payload = first_payload.read_bytes()
        first_payload.write_bytes(payload[:-1] + bytes((payload[-1] ^ 1,)))
    elif mutation == "foreign_payload":
        (manifest_path.parent / "payloads" / ("f" * 32 + ".bin")).write_bytes(b"foreign")
    elif mutation == "missing_payload":
        first_payload.unlink()
    else:
        _wrong_public_key, private_key = _write_x25519_keypair(tmp_path / "wrong-key")

    with pytest.raises(
        state_migration.YuvinStateMigrationError,
        match=expected_reason,
    ):
        state_migration.import_canonical_state_export(
            manifest_path,
            target_state_root=tmp_path / "target",
            command_id="import-1",
            recipient_private_key_file=private_key,
        )

    assert not (tmp_path / "target").exists()


def test_import_rejects_unknown_outer_field_before_target_claim(tmp_path):
    import yuvin.state_migration as state_migration

    manifest_path, _database = _export_fixture(
        tmp_path,
        include_invalid=False,
    )
    private_key = _recipient_private_key_for_manifest(manifest_path)
    outer = json.loads(manifest_path.read_text("utf-8"))
    outer["foreign_field"] = "must-be-rejected"
    manifest_path.write_text(json.dumps(outer), encoding="utf-8")
    with pytest.raises(
        state_migration.YuvinStateMigrationError,
        match="sealed_export_outer_manifest_invalid",
    ):
        state_migration.import_canonical_state_export(
            manifest_path,
            target_state_root=tmp_path / "target",
            command_id="import-1",
            recipient_private_key_file=private_key,
        )


@pytest.mark.parametrize(
    ("mutation", "expected_reason"),
    (
        ("unknown_field", "sealed_export_index_invalid"),
        ("duplicate_json_key", "sealed_export_index_invalid"),
        ("duplicate_payload_id", "sealed_export_index_invalid"),
        ("wrong_plaintext_hash", "sealed_export_plaintext_integrity_mismatch"),
    ),
)
def test_import_rejects_authenticated_but_invalid_encrypted_index_before_target(
    tmp_path,
    mutation,
    expected_reason,
):
    import yuvin.state_migration as state_migration

    manifest, _database = _export_fixture(tmp_path, include_invalid=False)

    def rewrite(index):
        if mutation == "unknown_field":
            index["credential"] = "must-not-escape"
        elif mutation == "duplicate_payload_id":
            duplicate = dict(index["files"][0])
            duplicate["relative_path"] = "foreign.sqlite3"
            index["files"].append(duplicate)
        elif mutation == "wrong_plaintext_hash":
            index["files"][0]["plaintext_sha256"] = "sha256:" + "0" * 64
        else:
            encoded = json.dumps(index, sort_keys=True, separators=(",", ":"))
            return encoded.replace(
                '"command_id":"backup-1",',
                '"command_id":"foreign","command_id":"backup-1",',
                1,
            ).encode("utf-8")
        return index

    _rewrite_encrypted_index(manifest, rewrite)
    with pytest.raises(
        state_migration.YuvinStateMigrationError,
        match=expected_reason,
    ) as exc_info:
        state_migration.import_canonical_state_export(
            manifest,
            target_state_root=tmp_path / "target",
            command_id="import-1",
            recipient_private_key_file=_recipient_private_key_for_manifest(manifest),
        )

    assert "credential" not in str(exc_info.value)
    assert not (tmp_path / "target").exists()


def test_import_rejects_oversized_declared_payload_before_body_read(
    tmp_path,
    monkeypatch,
):
    import yuvin.state_migration as state_migration

    manifest, _database = _export_fixture(tmp_path, include_invalid=False)
    outer = json.loads(manifest.read_text("utf-8"))
    outer["payloads"][0]["ciphertext_byte_count"] = (
        state_migration._MAX_SEALED_PAYLOAD_CIPHERTEXT_BYTES + 1
    )
    manifest.write_text(json.dumps(outer), encoding="utf-8")
    real_hash = state_migration._hash_regular_file

    def reject_payload_hash(path):
        if Path(path).parent.name == "payloads":
            raise AssertionError("payload body was hashed before declared-size rejection")
        return real_hash(path)

    monkeypatch.setattr(state_migration, "_hash_regular_file", reject_payload_hash)
    target = tmp_path / "target"
    with pytest.raises(
        state_migration.YuvinStateMigrationError,
        match="sealed_export_payload_too_large",
    ):
        state_migration.import_canonical_state_export(
            manifest,
            target_state_root=target,
            command_id="import-1",
            recipient_private_key_file=_recipient_private_key_for_manifest(manifest),
        )

    assert not target.exists()


def test_import_rejects_oversized_declared_index_before_body_read(
    tmp_path,
    monkeypatch,
):
    import yuvin.state_migration as state_migration

    manifest, _database = _export_fixture(tmp_path, include_invalid=False)
    outer = json.loads(manifest.read_text("utf-8"))
    index_record = next(
        item
        for item in outer["payloads"]
        if item["payload_id"] == outer["encrypted_index_payload_id"]
    )
    index_record["ciphertext_byte_count"] = (
        state_migration._MAX_MANIFEST_BYTES
        + state_migration._SEALED_PAYLOAD_NONCE_BYTES
        + state_migration._SEALED_STAGE_TAG_BYTES
        + 1
    )
    manifest.write_text(json.dumps(outer), encoding="utf-8")
    real_read = state_migration._read_regular_file

    def reject_payload_read(path, *, maximum_bytes):
        if Path(path).parent.name == "payloads":
            raise AssertionError("index body was read before declared-size rejection")
        return real_read(path, maximum_bytes=maximum_bytes)

    monkeypatch.setattr(state_migration, "_read_regular_file", reject_payload_read)
    target = tmp_path / "target"
    with pytest.raises(
        state_migration.YuvinStateMigrationError,
        match="sealed_export_index_invalid",
    ):
        state_migration.import_canonical_state_export(
            manifest,
            target_state_root=target,
            command_id="import-1",
            recipient_private_key_file=_recipient_private_key_for_manifest(manifest),
        )

    assert not target.exists()


def test_import_rejects_sparse_unexpected_extra_before_body_hash(
    tmp_path,
    monkeypatch,
):
    import yuvin.state_migration as state_migration

    manifest, _database = _export_fixture(tmp_path, include_invalid=False)
    unexpected = manifest.parent / "payloads" / ("f" * 32 + ".bin")
    with unexpected.open("wb") as stream:
        stream.truncate(state_migration._MAX_SEALED_PAYLOAD_CIPHERTEXT_BYTES + 1)
    real_hash = state_migration._hash_regular_file

    def reject_unexpected_hash(path):
        if Path(path) == unexpected:
            raise AssertionError("unexpected sparse file body was hashed")
        return real_hash(path)

    monkeypatch.setattr(state_migration, "_hash_regular_file", reject_unexpected_hash)
    target = tmp_path / "target"
    with pytest.raises(
        state_migration.YuvinStateMigrationError,
        match="sealed_export_inventory_invalid",
    ):
        state_migration.import_canonical_state_export(
            manifest,
            target_state_root=target,
            command_id="import-1",
            recipient_private_key_file=_recipient_private_key_for_manifest(manifest),
        )

    assert not target.exists()


def test_import_rejects_declared_ciphertext_aggregate_before_body_read(
    tmp_path,
    monkeypatch,
):
    import yuvin.state_migration as state_migration

    manifest, _database = _export_fixture(tmp_path, include_invalid=False)
    outer = json.loads(manifest.read_text("utf-8"))
    counts = [item["ciphertext_byte_count"] for item in outer["payloads"]]
    assert sum(counts) > max(counts)
    monkeypatch.setattr(
        state_migration,
        "_MAX_SEALED_BUNDLE_CIPHERTEXT_BYTES",
        max(counts),
    )
    real_read = state_migration._read_regular_file

    def reject_payload_read(path, *, maximum_bytes):
        if Path(path).parent.name == "payloads":
            raise AssertionError("payload body was read before aggregate rejection")
        return real_read(path, maximum_bytes=maximum_bytes)

    monkeypatch.setattr(state_migration, "_read_regular_file", reject_payload_read)
    target = tmp_path / "target"
    with pytest.raises(
        state_migration.YuvinStateMigrationError,
        match="sealed_export_bundle_too_large",
    ):
        state_migration.import_canonical_state_export(
            manifest,
            target_state_root=target,
            command_id="import-1",
            recipient_private_key_file=_recipient_private_key_for_manifest(manifest),
        )

    assert not target.exists()


def test_import_rejects_observed_ciphertext_aggregate_before_body_hash(
    tmp_path,
    monkeypatch,
):
    import yuvin.state_migration as state_migration

    manifest, _database = _export_fixture(tmp_path, include_invalid=False)
    outer = json.loads(manifest.read_text("utf-8"))
    declared_total = sum(
        item["ciphertext_byte_count"] for item in outer["payloads"]
    )
    payload_id = outer["payloads"][0]["payload_id"]
    payload_path = manifest.parent / "payloads" / f"{payload_id}.bin"
    with payload_path.open("r+b") as stream:
        stream.truncate(payload_path.stat().st_size + 128)
    monkeypatch.setattr(
        state_migration,
        "_MAX_SEALED_BUNDLE_CIPHERTEXT_BYTES",
        declared_total + 64,
    )
    real_hash = state_migration._hash_regular_file

    def reject_payload_hash(path):
        if Path(path).parent.name == "payloads":
            raise AssertionError("payload body was hashed before observed aggregate rejection")
        return real_hash(path)

    monkeypatch.setattr(state_migration, "_hash_regular_file", reject_payload_hash)
    target = tmp_path / "target"
    with pytest.raises(
        state_migration.YuvinStateMigrationError,
        match="sealed_export_bundle_too_large",
    ):
        state_migration.import_canonical_state_export(
            manifest,
            target_state_root=target,
            command_id="import-1",
            recipient_private_key_file=_recipient_private_key_for_manifest(manifest),
        )

    assert not target.exists()


def test_import_reads_index_first_and_releases_each_noncanonical_payload(
    tmp_path,
    monkeypatch,
):
    import yuvin.state_migration as state_migration

    source = tmp_path / "source"
    source.mkdir()
    _create_exportable_action_database(
        source / "action_state.sqlite3",
        invalid_kind="unknown_state",
        include_invalid=False,
    )
    (source / "aaa-private-note.txt").write_bytes(b"must remain ephemeral")
    public_key, private_key = _write_x25519_keypair(tmp_path)
    state_migration.export_legacy_state_root(
        source,
        export_root=tmp_path / "exports",
        command_id="backup-1",
        recipient_public_key_file=public_key,
    )
    manifest = tmp_path / "exports" / "backup-1" / "manifest.json"
    outer = json.loads(manifest.read_text("utf-8"))
    index_id = outer["encrypted_index_payload_id"]
    released_ciphertexts: set[str] = set()
    released_plaintexts: set[str] = set()
    released_index_containers: list[bool] = []
    events: list[str] = []
    prior_ciphertext: list[str] = []
    prior_plaintext: list[str] = []
    real_read = state_migration._read_regular_file
    real_unseal = state_migration._unseal_payload
    real_json_loads = state_migration._strict_json_loads

    class TrackedBytes(bytes):
        def __new__(cls, value, *, token, released):
            instance = super().__new__(cls, value)
            instance.token = token
            instance.released = released
            return instance

        def __del__(self):
            self.released.add(self.token)

    class TrackedIndex(dict):
        def __del__(self):
            released_index_containers.append(True)

    def tracked_json_loads(value):
        parsed = real_json_loads(value)
        if (
            isinstance(parsed, dict)
            and parsed.get("schema_version") == "yuvin.state_backup_index.v2"
        ):
            return TrackedIndex(parsed)
        return parsed

    def tracked_read(path, *, maximum_bytes):
        candidate = Path(path)
        value = real_read(candidate, maximum_bytes=maximum_bytes)
        if candidate.parent.name != "payloads":
            return value
        gc.collect()
        if prior_ciphertext:
            assert prior_ciphertext[-1] in released_ciphertexts
            assert released_index_containers
        token = candidate.stem
        events.append(f"read:{token}")
        prior_ciphertext.append(token)
        return TrackedBytes(
            value,
            token=token,
            released=released_ciphertexts,
        )

    def tracked_unseal(key, *, payload_id, command_id, ciphertext, reason_code):
        gc.collect()
        if prior_plaintext:
            assert prior_plaintext[-1] in released_plaintexts
        events.append(f"unseal:{payload_id}")
        value = real_unseal(
            key,
            payload_id=payload_id,
            command_id=command_id,
            ciphertext=ciphertext,
            reason_code=reason_code,
        )
        if payload_id == index_id:
            prior_plaintext.append(payload_id)
            return TrackedBytes(
                value,
                token=payload_id,
                released=released_plaintexts,
            )
        # The canonical database may be retained; the alphabetically first
        # noncanonical file must be released before the next decrypt.
        if not prior_plaintext or prior_plaintext[-1] == index_id:
            prior_plaintext.append(payload_id)
            return TrackedBytes(
                value,
                token=payload_id,
                released=released_plaintexts,
            )
        return value

    monkeypatch.setattr(state_migration, "_read_regular_file", tracked_read)
    monkeypatch.setattr(state_migration, "_unseal_payload", tracked_unseal)
    monkeypatch.setattr(state_migration, "_strict_json_loads", tracked_json_loads)
    receipt = state_migration.import_canonical_state_export(
        manifest,
        target_state_root=tmp_path / "target",
        command_id="import-1",
        recipient_private_key_file=private_key,
    )

    gc.collect()
    assert events[:2] == [f"read:{index_id}", f"unseal:{index_id}"]
    assert set(prior_ciphertext) == released_ciphertexts
    assert set(prior_plaintext) <= released_plaintexts
    assert receipt["imported_action_count"] == 1


def test_import_validates_maximum_index_file_records_in_place(tmp_path, monkeypatch):
    import yuvin.state_migration as state_migration

    maximum_files = 12
    monkeypatch.setattr(state_migration, "_MAX_MANIFEST_FILES", maximum_files)
    source = tmp_path / "source"
    source.mkdir()
    _create_exportable_action_database(
        source / "action_state.sqlite3",
        include_invalid=False,
    )
    for index in range(maximum_files - 1):
        (source / f"private-note-{index:02d}.txt").write_bytes(b"ephemeral")
    public_key, private_key = _write_x25519_keypair(tmp_path)
    state_migration.export_legacy_state_root(
        source,
        export_root=tmp_path / "exports",
        command_id="backup-1",
        recipient_public_key_file=public_key,
    )
    manifest = tmp_path / "exports" / "backup-1" / "manifest.json"
    real_validate = state_migration._validate_sealed_index
    in_place_results: list[bool] = []

    def observe_index_container(payload, *, outer):
        result = real_validate(payload, outer=outer)
        in_place_results.append(result[0] is payload["files"])
        return result

    monkeypatch.setattr(
        state_migration,
        "_validate_sealed_index",
        observe_index_container,
    )
    receipt = state_migration.import_canonical_state_export(
        manifest,
        target_state_root=tmp_path / "target",
        command_id="import-1",
        recipient_private_key_file=private_key,
    )

    assert in_place_results == [True]
    assert receipt["imported_action_count"] == 1


def test_export_many_files_closes_each_completed_ciphertext_descriptor(
    tmp_path,
    monkeypatch,
):
    import yuvin.state_migration as state_migration

    source = tmp_path / "source"
    source.mkdir()
    for index in range(24):
        (source / f"private-{index:02d}.bin").write_bytes(f"secret-{index}".encode())
    public_key, _private_key = _write_x25519_keypair(tmp_path)
    retained_counts: list[int] = []
    real_write = state_migration._CiphertextStage.write_public_bytes

    def observe_completed_write(stage, path, encoded):
        result = real_write(stage, path, encoded)
        retained_counts.append(len(stage._file_fds))
        return result

    monkeypatch.setattr(
        state_migration._CiphertextStage,
        "write_public_bytes",
        observe_completed_write,
    )
    state_migration.export_legacy_state_root(
        source,
        export_root=tmp_path / "exports",
        command_id="backup-1",
        recipient_public_key_file=public_key,
    )

    assert len(retained_counts) >= 26
    assert retained_counts and max(retained_counts) == 0


@pytest.mark.parametrize(
    ("mutation", "expected_reason"),
    (
        ("malformed_private_key", "recipient_key_invalid"),
        ("missing_complete_marker", "sealed_export_incomplete"),
        ("unknown_complete_field", "sealed_export_complete_marker_invalid"),
    ),
)
def test_import_rejects_key_and_completion_faults_before_target(
    tmp_path,
    mutation,
    expected_reason,
):
    import yuvin.state_migration as state_migration

    manifest, _database = _export_fixture(tmp_path, include_invalid=False)
    private_key = _recipient_private_key_for_manifest(manifest)
    if mutation == "malformed_private_key":
        private_key.write_bytes(private_key.read_bytes() + b"\n")
    elif mutation == "missing_complete_marker":
        (manifest.parent / "complete.json").unlink()
    else:
        marker_path = manifest.parent / "complete.json"
        marker = json.loads(marker_path.read_text("utf-8"))
        marker["credential"] = "must-not-escape"
        marker_path.write_text(json.dumps(marker), encoding="utf-8")

    with pytest.raises(
        state_migration.YuvinStateMigrationError,
        match=expected_reason,
    ) as exc_info:
        state_migration.import_canonical_state_export(
            manifest,
            target_state_root=tmp_path / "target",
            command_id="import-1",
            recipient_private_key_file=private_key,
        )

    assert "credential" not in str(exc_info.value)
    assert not (tmp_path / "target").exists()


@pytest.mark.parametrize(
    ("mutation", "expected_reason"),
    (
        ("duplicate_key", "export_manifest_invalid"),
        ("invalid_utc", "sealed_export_outer_manifest_invalid"),
    ),
)
def test_sealed_outer_manifest_rejects_duplicate_keys_and_invalid_utc(
    tmp_path,
    mutation,
    expected_reason,
):
    import yuvin.state_migration as state_migration

    source = tmp_path / "source"
    source.mkdir()
    (source / "action_state.sqlite3").write_bytes(b"fixture")
    public_key, private_key = _write_x25519_keypair(tmp_path)
    state_migration.export_legacy_state_root(
        source,
        export_root=tmp_path / "exports",
        command_id="backup-1",
        recipient_public_key_file=public_key,
    )
    manifest_path = tmp_path / "exports" / "backup-1" / "manifest.json"
    if mutation == "duplicate_key":
        encoded = manifest_path.read_text("utf-8")
        encoded = encoded.replace(
            '"command_id":"backup-1",',
            '"command_id":"foreign-command","command_id":"backup-1",',
            1,
        )
        manifest_path.write_text(encoded, encoding="utf-8")
    else:
        outer = json.loads(manifest_path.read_text("utf-8"))
        outer["created_at_utc"] = "tomorrow"
        manifest_path.write_text(json.dumps(outer), encoding="utf-8")

    with pytest.raises(
        state_migration.YuvinStateMigrationError,
        match=expected_reason,
    ):
        state_migration.import_canonical_state_export(
            manifest_path,
            target_state_root=tmp_path / "target",
            command_id="import-1",
            recipient_private_key_file=private_key,
        )

    assert not (tmp_path / "target").exists()


@pytest.mark.parametrize(
    "invalid_timestamp",
    (
        "2026-08-21 12:34:56Z",
        "2026-08-21T12:34Z",
        "2026-08-21T12:34:56.1234567Z",
    ),
)
def test_sealed_outer_manifest_rejects_noncanonical_utc(
    tmp_path,
    invalid_timestamp,
):
    import yuvin.state_migration as state_migration

    source = tmp_path / "source"
    source.mkdir()
    (source / "action_state.sqlite3").write_bytes(b"fixture")
    public_key, private_key = _write_x25519_keypair(tmp_path)
    state_migration.export_legacy_state_root(
        source,
        export_root=tmp_path / "exports",
        command_id="backup-1",
        recipient_public_key_file=public_key,
    )
    manifest_path = tmp_path / "exports" / "backup-1" / "manifest.json"
    outer = json.loads(manifest_path.read_text("utf-8"))
    outer["created_at_utc"] = invalid_timestamp
    manifest_path.write_text(json.dumps(outer), encoding="utf-8")

    with pytest.raises(
        state_migration.YuvinStateMigrationError,
        match="sealed_export_outer_manifest_invalid",
    ):
        state_migration.import_canonical_state_export(
            manifest_path,
            target_state_root=tmp_path / "target",
            command_id="import-1",
            recipient_private_key_file=private_key,
        )

    assert not (tmp_path / "target").exists()


def test_backup_is_read_only_and_hashes_every_exported_file(tmp_path):
    from yuvin.state_migration import export_legacy_state_root
    from yuvin.state_root_classifier import classify_state_root

    source = tmp_path / "source"
    nested = source / "nested"
    nested.mkdir(parents=True)
    database = source / "action_state.sqlite3"
    database.write_bytes(b"fixture")
    (nested / "operator-private-token.txt").write_bytes(b"receipt")
    before = {path: path.read_bytes() for path in (database, nested / "operator-private-token.txt")}
    observation_hash = classify_state_root(source).observation_hash

    receipt = export_legacy_state_root(
        source,
        export_root=tmp_path / "exports",
        command_id="backup-1",
        recipient_public_key_file=_ensure_x25519_keypair(tmp_path)[0],
        expected_observation_hash=observation_hash,
    )

    assert receipt["schema_version"] == "yuvin.state_backup_receipt.v2"
    assert receipt["source_mutation_count"] == 0
    assert receipt["file_count"] == 2
    assert receipt["ciphertext_payload_count"] == 3
    assert receipt["recipient_public_key_fingerprint"].startswith("sha256:")
    assert "operator-private-token" not in json.dumps(receipt, sort_keys=True)
    assert receipt["manifest_file_name"] == "manifest.json"
    assert {path: path.read_bytes() for path in before} == before
    manifest = json.loads((tmp_path / "exports" / "backup-1" / "manifest.json").read_text())
    assert manifest["schema_version"] == "yuvin.state_backup.v2"
    assert manifest["source_mutation_count"] == 0
    assert "observation_hash" not in manifest
    assert "operator-private-token" not in json.dumps(manifest, sort_keys=True)


def test_backup_rejects_observation_change_and_existing_target(tmp_path):
    from yuvin.state_migration import YuvinStateMigrationError, export_legacy_state_root

    source = tmp_path / "source"
    source.mkdir()
    (source / "action_state.sqlite3").write_bytes(b"fixture")
    with pytest.raises(YuvinStateMigrationError, match="source_observation_mismatch"):
        export_legacy_state_root(
            source,
            export_root=tmp_path / "exports",
            command_id="backup-1",
            recipient_public_key_file=_ensure_x25519_keypair(tmp_path)[0],
            expected_observation_hash="sha256:" + "0" * 64,
        )

    target = tmp_path / "exports" / "backup-1"
    target.mkdir(parents=True)
    (target / "occupied").write_text("occupied", encoding="utf-8")
    with pytest.raises(YuvinStateMigrationError, match="export_target_exists"):
        export_legacy_state_root(
            source,
            export_root=tmp_path / "exports",
            command_id="backup-1",
            recipient_public_key_file=_ensure_x25519_keypair(tmp_path)[0],
        )


def test_backup_rejects_source_link_without_copying_target(tmp_path):
    from yuvin.state_migration import YuvinStateMigrationError, export_legacy_state_root

    source = tmp_path / "source"
    outside = tmp_path / "outside"
    source.mkdir()
    outside.mkdir()
    (outside / "private.txt").write_text("private", encoding="utf-8")
    link = source / "linked"
    _make_directory_link_or_skip(link, outside)

    with pytest.raises(YuvinStateMigrationError, match="source_link_or_reparse_rejected"):
        export_legacy_state_root(
            source,
            export_root=tmp_path / "exports",
            command_id="backup-1",
            recipient_public_key_file=_ensure_x25519_keypair(tmp_path)[0],
        )
    assert not (tmp_path / "exports" / "backup-1").exists()


def test_backup_rejects_source_ancestor_swap_between_check_and_open(tmp_path, monkeypatch):
    import yuvin.state_migration as state_migration

    source = tmp_path / "source"
    source.mkdir()
    source_database = source / "action_state.sqlite3"
    source_database.write_bytes(b"trusted-source")
    outside = tmp_path / "outside"
    outside.mkdir()
    outside_database = outside / "action_state.sqlite3"
    outside_database.write_bytes(b"attacker-controlled")
    displaced = tmp_path / "source-displaced"
    real_open = state_migration.os.open
    swapped = False

    def swap_parent_before_open(path, flags, *args):
        nonlocal swapped
        candidate = Path(path)
        if not swapped and candidate == source_database:
            swapped = True
            source.rename(displaced)
            _make_directory_link_or_skip(source, outside)
        return real_open(path, flags, *args)

    monkeypatch.setattr(state_migration.os, "open", swap_parent_before_open)
    with pytest.raises(
        state_migration.YuvinStateMigrationError,
        match="file_identity_changed|file_ancestor_identity_changed",
    ):
        state_migration.export_legacy_state_root(
            source,
            export_root=tmp_path / "exports",
            command_id="backup-1",
            recipient_public_key_file=_ensure_x25519_keypair(tmp_path)[0],
        )

    assert swapped is True
    assert outside_database.read_bytes() == b"attacker-controlled"
    incomplete = tmp_path / "exports" / "backup-1"
    assert incomplete.is_dir()
    assert not (incomplete / "complete.json").exists()
    assert all(
        b"trusted-source" not in path.read_bytes()
        and b"attacker-controlled" not in path.read_bytes()
        for path in incomplete.rglob("*")
        if path.is_file()
    )


def test_backup_rejects_export_root_nested_inside_source(tmp_path):
    from yuvin.state_migration import YuvinStateMigrationError, export_legacy_state_root

    source = tmp_path / "source"
    source.mkdir()
    original = source / "action_state.sqlite3"
    original.write_bytes(b"fixture")

    with pytest.raises(YuvinStateMigrationError, match="export_root_overlaps_source"):
        export_legacy_state_root(
            source,
            export_root=source / "exports",
            command_id="backup-1",
            recipient_public_key_file=_ensure_x25519_keypair(tmp_path)[0],
        )

    assert list(source.iterdir()) == [original]
    assert original.read_bytes() == b"fixture"


def test_migration_rejection_never_creates_or_claims_a_bootable_target(tmp_path):
    from yuvin.state_migration import import_canonical_state_export

    manifest, source_database = _export_fixture(tmp_path)
    before = source_database.read_bytes()
    receipt = import_canonical_state_export(
        manifest,
        target_state_root=tmp_path / "target",
        command_id="import-1",
        recipient_private_key_file=_recipient_private_key_for_manifest(manifest),
    )

    assert receipt["schema_version"] == "yuvin.canonical_state_migration_receipt.v1"
    assert receipt["imported_action_count"] == 0
    assert receipt["rejected_record_count"] == 1
    assert receipt["rejected_record_digest"].startswith("sha256:")
    assert receipt["source_mutation_count"] == 0
    assert receipt["governance_claim_status"] == "not_claimed"
    assert source_database.read_bytes() == before
    assert not (tmp_path / "target").exists()


def test_migration_rejects_unknown_identity_json_field_without_leaking_it(tmp_path):
    from yuvin.state_migration import import_canonical_state_export

    manifest, _ = _export_fixture(tmp_path, invalid_kind="unknown_identity_field")
    receipt = import_canonical_state_export(
        manifest,
        target_state_root=tmp_path / "target",
        command_id="import-1",
        recipient_private_key_file=_recipient_private_key_for_manifest(manifest),
    )

    encoded = json.dumps(receipt, sort_keys=True)
    assert receipt["imported_action_count"] == 0
    assert receipt["rejected_record_count"] == 1
    assert "credential" not in encoded
    assert "must-not-escape" not in encoded
    assert str(tmp_path) not in encoded
    assert not (tmp_path / "target").exists()


@pytest.mark.parametrize("unknown_schema_kind", ("table", "column"))
def test_import_rejects_unknown_database_schema_before_target(tmp_path, unknown_schema_kind):
    from yuvin.state_migration import export_legacy_state_root, import_canonical_state_export

    source = tmp_path / "source"
    source.mkdir()
    database = source / "action_state.sqlite3"
    _create_exportable_action_database(database, include_invalid=False)
    with sqlite3.connect(database) as connection:
        if unknown_schema_kind == "table":
            connection.execute("CREATE TABLE operator_private_table (credential TEXT)")
        else:
            connection.execute("ALTER TABLE action_records_v2 ADD COLUMN credential TEXT")
    export_root = tmp_path / "exports"
    export_legacy_state_root(
        source,
        export_root=export_root,
        command_id="backup-1",
        recipient_public_key_file=_ensure_x25519_keypair(tmp_path)[0],
    )

    receipt = import_canonical_state_export(
        export_root / "backup-1" / "manifest.json",
        target_state_root=tmp_path / "target",
        command_id="import-1",
        recipient_private_key_file=tmp_path / "recipient-private.key",
    )
    encoded = json.dumps(receipt, sort_keys=True)
    assert receipt["imported_action_count"] == 0
    assert receipt["rejected_record_count"] == 1
    assert receipt["governance_claim_status"] == "not_claimed"
    assert "credential" not in encoded
    assert not (tmp_path / "target").exists()


def test_import_rejects_manifest_path_escape_before_creating_target(tmp_path):
    from yuvin.state_migration import YuvinStateMigrationError, import_canonical_state_export

    manifest, _ = _export_fixture(tmp_path, include_invalid=False)
    def add_path_escape(index):
        index["files"][0]["relative_path"] = "../source/action_state.sqlite3"
        return index

    _rewrite_encrypted_index(manifest, add_path_escape)

    with pytest.raises(YuvinStateMigrationError, match="sealed_export_index_invalid"):
        import_canonical_state_export(
            manifest,
            target_state_root=tmp_path / "target",
            command_id="import-1",
            recipient_private_key_file=tmp_path / "recipient-private.key",
        )
    assert not (tmp_path / "target").exists()


def test_import_rejects_target_nested_inside_read_only_export(tmp_path):
    from yuvin.state_migration import YuvinStateMigrationError, import_canonical_state_export

    manifest, _ = _export_fixture(tmp_path, include_invalid=False)
    target = manifest.parent / "target"

    with pytest.raises(YuvinStateMigrationError, match="target_overlaps_export"):
        import_canonical_state_export(
            manifest,
            target_state_root=target,
            command_id="import-1",
            recipient_private_key_file=_recipient_private_key_for_manifest(manifest),
        )
    assert not target.exists()


@pytest.mark.parametrize("target_kind", ["file", "directory", "symlink"])
def test_import_existing_target_nested_inside_bundle_is_fresh_only(
    tmp_path,
    monkeypatch,
    target_kind,
):
    import yuvin.state_migration as state_migration

    manifest, _ = _export_fixture(tmp_path, include_invalid=False)
    target = manifest.parent / f"existing-{target_kind}"
    foreign = tmp_path / "foreign-link-target"
    if target_kind == "file":
        target.write_bytes(b"foreign-file-must-survive")
    elif target_kind == "directory":
        target.mkdir()
        (target / "foreign.txt").write_bytes(b"foreign-directory-must-survive")
    else:
        foreign.mkdir()
        (foreign / "foreign.txt").write_bytes(b"foreign-link-must-survive")
        _make_directory_link_or_skip(target, foreign)

    before_identity = target.lstat()
    before_target = (
        target.read_bytes()
        if target_kind == "file"
        else _tree_file_snapshot(target)
    )
    before_foreign = _tree_file_snapshot(foreign) if target_kind == "symlink" else None
    claim_calls: list[str] = []

    def observe_claim(*_args, **_kwargs):
        claim_calls.append("claim")
        raise AssertionError("existing target reached the claim writer")

    monkeypatch.setattr(
        state_migration,
        "_claim_published_canonical_import",
        observe_claim,
    )
    with pytest.raises(state_migration.YuvinStateMigrationError) as exc_info:
        state_migration.import_canonical_state_export(
            manifest,
            target_state_root=target,
            command_id="import-1",
            recipient_private_key_file=_recipient_private_key_for_manifest(manifest),
        )

    after_identity = target.lstat()
    assert str(exc_info.value) == "target_state_root_exists"
    assert claim_calls == []
    assert (after_identity.st_dev, after_identity.st_ino, after_identity.st_mode) == (
        before_identity.st_dev,
        before_identity.st_ino,
        before_identity.st_mode,
    )
    assert (
        target.read_bytes()
        if target_kind == "file"
        else _tree_file_snapshot(target)
    ) == before_target
    if before_foreign is not None:
        assert _tree_file_snapshot(foreign) == before_foreign


def test_governance_claim_happens_after_final_receipt_with_no_post_claim_rewrite(
    tmp_path,
    monkeypatch,
):
    from yuvin.installation_store import InstallationProfileStore
    from yuvin.state_migration import import_canonical_state_export

    manifest, _ = _export_fixture(tmp_path, include_invalid=False)
    target = tmp_path / "target"
    observed_final = False
    durable_before_claim = b""
    real_backfill = InstallationProfileStore.backfill_existing_profile

    def assert_final_receipt_before_claim(store, **kwargs):
        nonlocal observed_final, durable_before_claim
        receipt_path = target / "receipts" / "state_migration_receipt.json"
        durable_before_claim = receipt_path.read_bytes()
        pending = json.loads(durable_before_claim)
        observed_final = pending["governance_claim_status"] == "not_claimed_at_receipt"
        return real_backfill(store, **kwargs)

    monkeypatch.setattr(InstallationProfileStore, "backfill_existing_profile", assert_final_receipt_before_claim)
    receipt = import_canonical_state_export(
        manifest,
        target_state_root=target,
        command_id="import-1",
        recipient_private_key_file=_recipient_private_key_for_manifest(manifest),
    )

    assert observed_final is True
    assert receipt["governance_claim_status"] == "not_claimed_at_receipt"
    assert (target / "receipts" / "state_migration_receipt.json").read_bytes() == durable_before_claim


def test_import_loads_sqlite_through_verified_descriptor_and_creates_no_source_sidecars(
    tmp_path,
    monkeypatch,
):
    import yuvin.state_migration as state_migration

    manifest, _ = _export_fixture(tmp_path, include_invalid=False)
    export_directory = manifest.parent
    before_names = sorted(path.name for path in export_directory.iterdir())
    observed_databases: list[tuple[str, bool]] = []
    real_connect = sqlite3.connect

    def observe_connect(database, *args, **kwargs):
        observed_databases.append((str(database), bool(kwargs.get("uri"))))
        return real_connect(database, *args, **kwargs)

    monkeypatch.setattr(state_migration.sqlite3, "connect", observe_connect)
    state_migration.import_canonical_state_export(
        manifest,
        target_state_root=tmp_path / "target",
        command_id="import-1",
        recipient_private_key_file=_recipient_private_key_for_manifest(manifest),
    )

    assert observed_databases[:2] == [(":memory:", False), (":memory:", False)]
    assert all(str(export_directory) not in database for database, _ in observed_databases)
    assert sorted(path.name for path in export_directory.iterdir()) == before_names


def test_import_uses_exact_inventory_snapshot_bytes_across_swap_and_restore(
    tmp_path,
    monkeypatch,
):
    import yuvin.state_migration as state_migration

    manifest, _ = _export_fixture(tmp_path, include_invalid=False)
    outer = json.loads(manifest.read_text("utf-8"))
    payload_id = outer["payloads"][0]["payload_id"]
    export_payload = manifest.parent / "payloads" / f"{payload_id}.bin"
    attacker_payload = tmp_path / "attacker.bin"
    attacker_payload.write_bytes(os.urandom(export_payload.stat().st_size))
    saved_original = tmp_path / "saved-original.bin"
    real_read_records = state_migration._read_valid_canonical_records
    swapped = False

    def swap_path_only_while_parsing(snapshot_or_path):
        nonlocal swapped
        swapped = True
        export_payload.rename(saved_original)
        attacker_payload.rename(export_payload)
        try:
            return real_read_records(snapshot_or_path)
        finally:
            export_payload.rename(attacker_payload)
            saved_original.rename(export_payload)

    monkeypatch.setattr(
        state_migration,
        "_read_valid_canonical_records",
        swap_path_only_while_parsing,
    )
    target = tmp_path / "target"
    state_migration.import_canonical_state_export(
        manifest,
        target_state_root=target,
        command_id="import-1",
        recipient_private_key_file=_recipient_private_key_for_manifest(manifest),
    )

    assert swapped is True
    with sqlite3.connect(target / "action_state.sqlite3") as connection:
        imported_ids = {
            row[0] for row in connection.execute("SELECT action_id FROM action_records_v2")
        }
    assert imported_ids == {"action-valid"}


def test_import_rejects_unmanifested_sidecar_added_after_export(tmp_path):
    from yuvin.state_migration import YuvinStateMigrationError, import_canonical_state_export

    manifest, _ = _export_fixture(tmp_path, include_invalid=False)
    (manifest.parent / "action_state.sqlite3-wal").write_bytes(b"late-sidecar")

    with pytest.raises(
        YuvinStateMigrationError,
        match="sealed_export_inventory_invalid",
    ):
        import_canonical_state_export(
            manifest,
            target_state_root=tmp_path / "target",
            command_id="import-1",
            recipient_private_key_file=tmp_path / "recipient-private.key",
        )
    assert not (tmp_path / "target").exists()


def test_import_never_reopens_bundle_after_authenticated_in_memory_snapshot(
    tmp_path,
    monkeypatch,
):
    import yuvin.state_migration as state_migration

    manifest, _ = _export_fixture(tmp_path, include_invalid=False)
    real_read = state_migration._read_valid_canonical_records

    def read_then_add_sidecar(database):
        result = real_read(database)
        (manifest.parent / "action_state.sqlite3-wal").write_bytes(b"raced-sidecar")
        return result

    monkeypatch.setattr(state_migration, "_read_valid_canonical_records", read_then_add_sidecar)
    receipt = state_migration.import_canonical_state_export(
        manifest,
        target_state_root=tmp_path / "target",
        command_id="import-1",
        recipient_private_key_file=tmp_path / "recipient-private.key",
    )
    assert receipt["complete_import"] is True
    assert (manifest.parent / "action_state.sqlite3-wal").read_bytes() == b"raced-sidecar"


def test_import_rejects_export_ancestor_swap_before_payload_descriptor_open(
    tmp_path,
    monkeypatch,
):
    import yuvin.state_migration as state_migration

    manifest, _ = _export_fixture(tmp_path, include_invalid=False)
    export_directory = manifest.parent
    outer = json.loads(manifest.read_text("utf-8"))
    payload_id = outer["payloads"][0]["payload_id"]
    export_payload = export_directory / "payloads" / f"{payload_id}.bin"
    outside = tmp_path / "outside-export"
    outside.mkdir()
    for path in export_directory.rglob("*"):
        relative = path.relative_to(export_directory)
        destination = outside / relative
        if path.is_dir():
            destination.mkdir(parents=True, exist_ok=True)
        else:
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(path.read_bytes())
    displaced = export_directory.with_name(export_directory.name + "-displaced")
    real_open = state_migration.os.open
    payload_open_count = 0
    swapped = False

    def swap_export_before_payload_open(path, flags, *args):
        nonlocal payload_open_count, swapped
        candidate = Path(path)
        if candidate == export_payload:
            payload_open_count += 1
            if payload_open_count == 1:
                swapped = True
                export_directory.rename(displaced)
                _make_directory_link_or_skip(export_directory, outside)
        return real_open(path, flags, *args)

    monkeypatch.setattr(state_migration.os, "open", swap_export_before_payload_open)
    with pytest.raises(
        state_migration.YuvinStateMigrationError,
        match="file_identity_changed|file_ancestor_identity_changed",
    ):
        state_migration.import_canonical_state_export(
            manifest,
            target_state_root=tmp_path / "target",
            command_id="import-1",
            recipient_private_key_file=tmp_path / "recipient-private.key",
        )

    assert swapped is True
    assert not (tmp_path / "target").exists()


@pytest.mark.parametrize("sidecar_suffix", ("-wal", "-shm", "-journal"))
def test_import_fails_closed_for_uncheckpointed_sqlite_sidecar(tmp_path, sidecar_suffix):
    from yuvin.state_migration import (
        YuvinStateMigrationError,
        export_legacy_state_root,
        import_canonical_state_export,
    )

    source = tmp_path / "source"
    source.mkdir()
    _create_exportable_action_database(source / "action_state.sqlite3")
    (source / f"action_state.sqlite3{sidecar_suffix}").write_bytes(b"uncheckpointed")
    export_root = tmp_path / "exports"
    export_legacy_state_root(
        source,
        export_root=export_root,
        command_id="backup-1",
        recipient_public_key_file=_ensure_x25519_keypair(tmp_path)[0],
    )

    with pytest.raises(
        YuvinStateMigrationError,
        match="canonical_action_database_not_checkpointed",
    ):
        import_canonical_state_export(
            export_root / "backup-1" / "manifest.json",
            target_state_root=tmp_path / "target",
            command_id="import-1",
            recipient_private_key_file=tmp_path / "recipient-private.key",
        )
    assert not (tmp_path / "target").exists()


def test_import_accepts_idempotent_creation_replay_bound_to_original_receipt(tmp_path):
    from yuvin.state_migration import import_canonical_state_export

    source = tmp_path / "source"
    source.mkdir()
    database = source / "action_state.sqlite3"
    _create_exportable_action_database(database, include_invalid=False)
    with sqlite3.connect(database) as connection:
        connection.execute(
            "INSERT INTO action_creation_commands_v2 VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                "tenant-a",
                "create-valid-replay",
                "action-valid",
                "sha256:" + "5" * 64,
                "event-create-valid",
                "receipt-create-valid",
                _NOW,
            ),
        )
    from yuvin.state_migration import export_legacy_state_root

    export_root = tmp_path / "exports"
    export_legacy_state_root(
        source,
        export_root=export_root,
        command_id="backup-1",
        recipient_public_key_file=_ensure_x25519_keypair(tmp_path)[0],
    )
    receipt = import_canonical_state_export(
        export_root / "backup-1" / "manifest.json",
        target_state_root=tmp_path / "target",
        command_id="import-1",
        recipient_private_key_file=tmp_path / "recipient-private.key",
    )

    assert receipt["imported_action_count"] == 1
    assert receipt["rejected_record_count"] == 0
    with sqlite3.connect(tmp_path / "target" / "action_state.sqlite3") as connection:
        count = connection.execute(
            "SELECT COUNT(*) FROM action_creation_commands_v2 WHERE action_id = 'action-valid'"
        ).fetchone()[0]
    assert count == 2


@pytest.mark.parametrize(
    "mutation_kind",
    (
        "identity_schema",
        "identity_nonstring",
        "identity_duplicate_key",
        "artifact_schema",
        "artifact_duplicate",
    ),
)
def test_import_rejects_noncanonical_nested_v2_payloads_before_target(
    tmp_path,
    mutation_kind,
):
    from yuvin.state_migration import export_legacy_state_root, import_canonical_state_export

    source = tmp_path / "source"
    source.mkdir()
    database = source / "action_state.sqlite3"
    _create_exportable_action_database(database, include_invalid=False)
    with sqlite3.connect(database) as connection:
        if mutation_kind.startswith("identity_"):
            identity = dict(_IDENTITY_FIELDS)
            if mutation_kind == "identity_schema":
                identity["schema_version"] = "yuvin.action_lifecycle.v1"
                encoded = json.dumps(identity, sort_keys=True)
            elif mutation_kind == "identity_nonstring":
                identity["process_id"] = 7
                encoded = json.dumps(identity, sort_keys=True)
            else:
                encoded = json.dumps(identity, sort_keys=True)
                encoded = encoded[:-1] + ', "process_id": "process-1"}'
            connection.execute(
                "UPDATE action_records_v2 SET identity_json = ? WHERE action_id = 'action-valid'",
                (encoded,),
            )
        else:
            row = connection.execute(
                "SELECT transition_id, evidence_refs_json FROM action_transitions_v2 "
                "WHERE action_id = 'action-valid' ORDER BY state_version LIMIT 1"
            ).fetchone()
            refs = json.loads(row[1])
            if mutation_kind == "artifact_schema":
                refs[0]["schema_version"] = "yuvin.action_lifecycle.v1"
            else:
                refs.append(dict(refs[0]))
            connection.execute(
                "UPDATE action_transitions_v2 SET evidence_refs_json = ? WHERE transition_id = ?",
                (json.dumps(refs, sort_keys=True), row[0]),
            )
    export_root = tmp_path / "exports"
    export_legacy_state_root(
        source,
        export_root=export_root,
        command_id="backup-1",
        recipient_public_key_file=_ensure_x25519_keypair(tmp_path)[0],
    )

    receipt = import_canonical_state_export(
        export_root / "backup-1" / "manifest.json",
        target_state_root=tmp_path / "target",
        command_id="import-1",
        recipient_private_key_file=tmp_path / "recipient-private.key",
    )
    assert receipt["imported_action_count"] == 0
    assert receipt["rejected_record_count"] == 1
    assert receipt["governance_claim_status"] == "not_claimed"
    assert not (tmp_path / "target").exists()


def test_import_rejects_duplicate_action_rows_deterministically_before_write(tmp_path):
    from yuvin.state_migration import export_legacy_state_root, import_canonical_state_export

    source = tmp_path / "source"
    source.mkdir()
    database = source / "action_state.sqlite3"
    _create_exportable_action_database(database, include_invalid=False)
    with sqlite3.connect(database) as connection:
        row = connection.execute("SELECT * FROM action_records_v2").fetchone()
        connection.execute("ALTER TABLE action_records_v2 RENAME TO action_records_old")
        connection.execute(
            """
            CREATE TABLE action_records_v2 (
                tenant_id TEXT, action_id TEXT, identity_json TEXT, state TEXT,
                state_version INTEGER, last_transition_id TEXT, created_at TEXT,
                updated_at TEXT, schema_version TEXT
            )
            """
        )
        connection.executemany(
            "INSERT INTO action_records_v2 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (tuple(row), tuple(row)),
        )
        connection.execute("DROP TABLE action_records_old")
    export_root = tmp_path / "exports"
    export_legacy_state_root(
        source,
        export_root=export_root,
        command_id="backup-1",
        recipient_public_key_file=_ensure_x25519_keypair(tmp_path)[0],
    )

    receipt = import_canonical_state_export(
        export_root / "backup-1" / "manifest.json",
        target_state_root=tmp_path / "target",
        command_id="import-1",
        recipient_private_key_file=tmp_path / "recipient-private.key",
    )
    assert receipt["imported_action_count"] == 0
    assert receipt["rejected_record_count"] == 1
    assert not (tmp_path / "target").exists()
    repeated = import_canonical_state_export(
        export_root / "backup-1" / "manifest.json",
        target_state_root=tmp_path / "target-repeated",
        command_id="import-1",
        recipient_private_key_file=tmp_path / "recipient-private.key",
    )
    assert repeated["rejected_record_digest"] == receipt["rejected_record_digest"]
    assert not (tmp_path / "target-repeated").exists()


@pytest.mark.parametrize("identifier_kind", ("command_id", "event_id", "receipt_id"))
def test_import_rejects_identifiers_reused_across_actions_before_write(
    tmp_path,
    identifier_kind,
):
    from yuvin.state_migration import export_legacy_state_root, import_canonical_state_export

    source = tmp_path / "source"
    source.mkdir()
    database = source / "action_state.sqlite3"
    _create_exportable_action_database(database, include_invalid=False)
    _add_second_valid_action(database, reused_identifier_kind=identifier_kind)
    export_root = tmp_path / "exports"
    export_legacy_state_root(
        source,
        export_root=export_root,
        command_id="backup-1",
        recipient_public_key_file=_ensure_x25519_keypair(tmp_path)[0],
    )

    receipt = import_canonical_state_export(
        export_root / "backup-1" / "manifest.json",
        target_state_root=tmp_path / "target",
        command_id="import-1",
        recipient_private_key_file=tmp_path / "recipient-private.key",
    )

    assert receipt["imported_action_count"] == 0
    assert receipt["rejected_record_count"] >= 1
    assert receipt["governance_claim_status"] == "not_claimed"
    assert not (tmp_path / "target").exists()




def test_export_final_inventory_detects_source_change_during_manifest_finalize(
    tmp_path,
    monkeypatch,
):
    import yuvin.state_migration as state_migration

    source = tmp_path / "source"
    source.mkdir()
    source_database = source / "action_state.sqlite3"
    source_database.write_bytes(b"before")
    export_root = tmp_path / "exports"
    real_write_json = state_migration._CiphertextStage.write_public_json

    def mutate_source_then_write(stage, path, payload):
        if Path(path).name == "manifest.json":
            source_database.write_bytes(b"after")
        return real_write_json(stage, path, payload)

    monkeypatch.setattr(
        state_migration._CiphertextStage,
        "write_public_json",
        mutate_source_then_write,
    )
    with pytest.raises(
        state_migration.YuvinStateMigrationError,
        match="source_changed_during_export",
    ):
        state_migration.export_legacy_state_root(
            source,
            export_root=export_root,
            command_id="backup-1",
            recipient_public_key_file=_ensure_x25519_keypair(tmp_path)[0],
        )

    assert source_database.read_bytes() == b"after"
    assert not (export_root / "backup-1" / "complete.json").exists()


@pytest.mark.skipif(os.name != "nt", reason="Windows directory-handle swap denial")
def test_import_holds_staging_root_against_target_ancestor_swap(tmp_path, monkeypatch):
    import yuvin.state_migration as state_migration

    manifest, _ = _export_fixture(tmp_path, include_invalid=False)
    outside = tmp_path / "outside-target"
    outside.mkdir()
    target = tmp_path / "target"
    real_create = state_migration._OwnedStage.create_file
    swap_attempted = False
    swap_blocked = False

    def swap_stage_before_create(stage_owner, path):
        nonlocal swap_attempted, swap_blocked
        candidate = Path(path)
        if not swap_attempted and candidate.name == "action_state.sqlite3":
            swap_attempted = True
            stage = candidate.parent
            displaced = stage.with_name(stage.name + ".displaced")
            try:
                stage.rename(displaced)
            except PermissionError:
                swap_blocked = True
            else:
                _make_directory_link_or_skip(stage, outside)
        return real_create(stage_owner, path)

    monkeypatch.setattr(state_migration._OwnedStage, "create_file", swap_stage_before_create)
    receipt = state_migration.import_canonical_state_export(
        manifest,
        target_state_root=target,
        command_id="import-1",
        recipient_private_key_file=tmp_path / "recipient-private.key",
    )

    assert receipt["complete_import"] is True
    assert swap_attempted is True
    assert swap_blocked is True
    assert not (outside / "action_state.sqlite3").exists()
    assert target.exists()


def test_import_receipt_failure_leaves_no_database_staging_residue(tmp_path, monkeypatch):
    import yuvin.state_migration as state_migration

    manifest, _ = _export_fixture(tmp_path, include_invalid=False)
    real_write = state_migration._OwnedStage.write_json

    def fail_receipt_write(stage, path, payload):
        if Path(path).name == "state_migration_receipt.json":
            raise OSError("private-receipt-failure")
        return real_write(stage, path, payload)

    monkeypatch.setattr(state_migration._OwnedStage, "write_json", fail_receipt_write)
    with pytest.raises(state_migration.YuvinStateMigrationError):
        state_migration.import_canonical_state_export(
            manifest,
            target_state_root=tmp_path / "target",
            command_id="import-1",
            recipient_private_key_file=tmp_path / "recipient-private.key",
        )

    assert not (tmp_path / "target").exists()
    assert all(
        b"SQLite format 3" not in path.read_bytes()
        for stage in tmp_path.glob(".target.import-*")
        for path in stage.rglob("*")
        if path.is_file()
    )


def test_import_holds_published_root_identity_through_governance_claim(tmp_path, monkeypatch):
    from yuvin.installation_store import InstallationProfileStore
    from yuvin.profile_selection import select_installation_profile
    import yuvin.state_migration as state_migration

    manifest, _ = _export_fixture(tmp_path, include_invalid=False)
    target = tmp_path / "target"
    displaced = tmp_path / "target-owned-displaced"
    real_store = InstallationProfileStore
    attempted_swap = False

    def swap_target_before_store(*args, **kwargs):
        nonlocal attempted_swap
        attempted_swap = True
        target.rename(displaced)
        target.mkdir()
        (target / "foreign.txt").write_text("foreign", encoding="utf-8")
        return real_store(*args, **kwargs)

    monkeypatch.setattr(state_migration, "InstallationProfileStore", swap_target_before_store)
    with pytest.raises(state_migration.YuvinStateMigrationError):
        state_migration.import_canonical_state_export(
            manifest,
            target_state_root=target,
            command_id="import-1",
            recipient_private_key_file=tmp_path / "recipient-private.key",
        )

    assert attempted_swap is True
    if target.exists():
        selected = select_installation_profile(
            state_root=target,
            environ={},
            created_by_release="test-release",
        )
        assert selected.effective_profile_id == ""
    assert not (target / "installation_profile.sqlite3").exists()


def test_import_claim_cannot_be_redirected_by_swap_restore_during_backfill(
    tmp_path,
    monkeypatch,
):
    from yuvin.installation_store import InstallationProfileStore
    from yuvin.profile_selection import select_installation_profile
    import yuvin.state_migration as state_migration

    manifest, _ = _export_fixture(tmp_path, include_invalid=False)
    target = tmp_path / "target"
    displaced = tmp_path / "target-owned-displaced"
    real_backfill = InstallationProfileStore.backfill_existing_profile
    swap_attempted = False
    swap_blocked = False
    foreign_claimed = False

    def swap_restore_during_backfill(store, **kwargs):
        nonlocal swap_attempted, swap_blocked, foreign_claimed
        swap_attempted = True
        try:
            target.rename(displaced)
        except PermissionError:
            swap_blocked = True
            return real_backfill(store, **kwargs)

        target.mkdir()
        foreign_marker = target / "foreign.txt"
        foreign_marker.write_text("foreign", encoding="utf-8")
        try:
            result = real_backfill(store, **kwargs)
            foreign_claimed = any(
                (target / name).exists()
                for name in (
                    "installation_profile.sqlite3",
                    ".yuvin_installation_binding.json",
                )
            )
            return result
        finally:
            foreign_marker.unlink()
            target.rmdir()
            displaced.rename(target)

    monkeypatch.setattr(
        InstallationProfileStore,
        "backfill_existing_profile",
        swap_restore_during_backfill,
    )
    receipt = state_migration.import_canonical_state_export(
        manifest,
        target_state_root=target,
        command_id="import-1",
        recipient_private_key_file=tmp_path / "recipient-private.key",
    )

    selected = select_installation_profile(
        state_root=target,
        environ={},
        created_by_release="test-release",
    )
    assert receipt["complete_import"] is True
    assert swap_attempted is True
    assert swap_blocked or not foreign_claimed
    assert foreign_claimed is False
    assert selected.effective_profile_id == "governance"


def test_installation_backfill_writes_only_through_trusted_root_anchor(tmp_path):
    from yuvin.installation_store import InstallationProfileStore
    from yuvin.state_root_classifier import classify_state_root

    target = tmp_path / "target"
    target.mkdir()
    (target / "action_state.sqlite3").write_bytes(b"owned")
    original_identity = classify_state_root(target).root_identity_hash
    displaced = tmp_path / "target-owned-displaced"
    target.rename(displaced)
    target.mkdir()
    (target / "foreign.txt").write_text("foreign", encoding="utf-8")

    store = InstallationProfileStore(
        target,
        created_by_release="yuvin-state-migration-v1",
        trusted_io_root=displaced,
        trusted_root_identity_hash=original_identity,
    )
    store.backfill_existing_profile(
        profile_id="governance",
        expected_generation=0,
        actor_kind="operator",
        command_id="import-1",
    )

    assert (displaced / "installation_profile.sqlite3").is_file()
    assert (displaced / ".yuvin_installation_binding.json").is_file()
    assert not (target / "installation_profile.sqlite3").exists()
    assert not (target / ".yuvin_installation_binding.json").exists()
    assert (target / "foreign.txt").read_text(encoding="utf-8") == "foreign"


def test_import_existing_self_consistent_migration_target_is_never_claimed(
    tmp_path,
    monkeypatch,
):
    from yuvin.installation_store import InstallationProfileStore, InstallationProfileStoreError
    import yuvin.state_migration as state_migration

    manifest, _ = _export_fixture(tmp_path, include_invalid=False)
    owned_target = tmp_path / "owned-target"

    def fail_before_claim(_store, **_kwargs):
        raise InstallationProfileStoreError("claim-not-started")

    monkeypatch.setattr(
        InstallationProfileStore,
        "backfill_existing_profile",
        fail_before_claim,
    )
    with pytest.raises(
        state_migration.YuvinStateMigrationError,
        match="governance_claim_failed",
    ):
        state_migration.import_canonical_state_export(
            manifest,
            target_state_root=owned_target,
            command_id="import-1",
            recipient_private_key_file=tmp_path / "recipient-private.key",
        )

    forged_target = tmp_path / "forged-target"
    for relative_path in (
        "action_state.sqlite3",
        ".yuvin-migration-provenance",
        "receipts/state_migration_receipt.json",
    ):
        source_path = owned_target.joinpath(*relative_path.split("/"))
        target_path = forged_target.joinpath(*relative_path.split("/"))
        target_path.parent.mkdir(parents=True, exist_ok=True)
        target_path.write_bytes(source_path.read_bytes())
    before = _tree_file_snapshot(forged_target)
    claim_calls: list[str] = []

    def observe_claim(_store, **_kwargs):
        claim_calls.append("claim")
        raise AssertionError("existing target reached the claim writer")

    monkeypatch.setattr(
        InstallationProfileStore,
        "backfill_existing_profile",
        observe_claim,
    )
    with pytest.raises(state_migration.YuvinStateMigrationError) as exc_info:
        state_migration.import_canonical_state_export(
            manifest,
            target_state_root=forged_target,
            command_id="import-1",
            recipient_private_key_file=tmp_path / "recipient-private.key",
        )

    assert str(exc_info.value) == "target_state_root_exists"
    assert claim_calls == []
    assert _tree_file_snapshot(forged_target) == before


def test_import_preclaim_failure_leaves_interrupted_target_fresh_only(
    tmp_path,
    monkeypatch,
):
    from yuvin.installation_store import InstallationProfileStore, InstallationProfileStoreError
    from yuvin.profile_selection import select_installation_profile
    import yuvin.state_migration as state_migration

    manifest, _ = _export_fixture(tmp_path, include_invalid=False)
    target = tmp_path / "target"
    real_backfill = InstallationProfileStore.backfill_existing_profile
    calls = 0

    def fail_first_claim(store, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise InstallationProfileStoreError("C:/operator/private/claim")
        return real_backfill(store, **kwargs)

    monkeypatch.setattr(InstallationProfileStore, "backfill_existing_profile", fail_first_claim)
    with pytest.raises(state_migration.YuvinStateMigrationError) as exc_info:
        state_migration.import_canonical_state_export(
            manifest,
            target_state_root=target,
            command_id="import-1",
            recipient_private_key_file=tmp_path / "recipient-private.key",
        )
    assert str(exc_info.value) == "governance_claim_failed"
    failed = select_installation_profile(
        state_root=target,
        environ={},
        created_by_release="test-release",
    )
    assert failed.migration_required is True

    before = _tree_file_snapshot(target)
    with pytest.raises(state_migration.YuvinStateMigrationError) as exc_info:
        state_migration.import_canonical_state_export(
            manifest,
            target_state_root=target,
            command_id="import-1",
            recipient_private_key_file=tmp_path / "recipient-private.key",
        )
    assert str(exc_info.value) == "target_state_root_exists"
    assert calls == 1
    assert _tree_file_snapshot(target) == before


def test_import_mid_claim_failure_leaves_fresh_only_interrupted_state(
    tmp_path,
    monkeypatch,
):
    from yuvin.installation_store import InstallationProfileStore, InstallationProfileStoreError
    from yuvin.profile_selection import select_installation_profile
    import yuvin.state_migration as state_migration

    manifest, _ = _export_fixture(tmp_path, include_invalid=False)
    target = tmp_path / "target"
    real_append_event = InstallationProfileStore._append_event
    calls = 0

    def fail_after_schema_identity_and_staged_marker(store, connection, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise InstallationProfileStoreError("mid-claim-failure")
        return real_append_event(store, connection, **kwargs)

    monkeypatch.setattr(
        InstallationProfileStore,
        "_append_event",
        fail_after_schema_identity_and_staged_marker,
    )
    with pytest.raises(
        state_migration.YuvinStateMigrationError,
        match="governance_claim_failed",
    ):
        state_migration.import_canonical_state_export(
            manifest,
            target_state_root=target,
            command_id="import-1",
            recipient_private_key_file=tmp_path / "recipient-private.key",
        )

    failed = select_installation_profile(
        state_root=target,
        environ={},
        created_by_release="test-release",
    )
    assert failed.migration_required is True
    assert not (target / ".yuvin_installation_binding.json").exists()
    assert {
        path.relative_to(target).as_posix()
        for path in target.rglob("*")
        if path.is_file()
    } == {
        ".yuvin-migration-provenance",
        ".yuvin_installation_binding.json.staged",
        "action_state.sqlite3",
        "installation_profile.sqlite3",
        "receipts/state_migration_receipt.json",
    }

    before = _tree_file_snapshot(target)
    with pytest.raises(
        state_migration.YuvinStateMigrationError,
        match="target_state_root_exists",
    ):
        state_migration.import_canonical_state_export(
            manifest,
            target_state_root=target,
            command_id="import-1",
            recipient_private_key_file=tmp_path / "recipient-private.key",
        )
    assert calls == 1
    assert _tree_file_snapshot(target) == before


def test_import_rerun_leaves_foreign_addition_untouched(
    tmp_path,
    monkeypatch,
):
    from yuvin.installation_store import InstallationProfileStore, InstallationProfileStoreError
    import yuvin.state_migration as state_migration

    manifest, _ = _export_fixture(tmp_path, include_invalid=False)
    target = tmp_path / "target"

    def fail_mid_claim(_store, _connection, **_kwargs):
        raise InstallationProfileStoreError("mid-claim-failure")

    monkeypatch.setattr(InstallationProfileStore, "_append_event", fail_mid_claim)
    with pytest.raises(state_migration.YuvinStateMigrationError, match="governance_claim_failed"):
        state_migration.import_canonical_state_export(
            manifest,
            target_state_root=target,
            command_id="import-1",
            recipient_private_key_file=tmp_path / "recipient-private.key",
        )

    foreign = target / "foreign-added.txt"
    foreign.write_text("foreign", encoding="utf-8")
    with pytest.raises(
        state_migration.YuvinStateMigrationError,
        match="target_state_root_exists",
    ):
        state_migration.import_canonical_state_export(
            manifest,
            target_state_root=target,
            command_id="import-1",
            recipient_private_key_file=tmp_path / "recipient-private.key",
        )

    assert foreign.read_text(encoding="utf-8") == "foreign"


def test_import_rerun_leaves_foreign_profile_database_content_untouched(
    tmp_path,
    monkeypatch,
):
    from yuvin.installation_store import InstallationProfileStore, InstallationProfileStoreError
    import yuvin.state_migration as state_migration

    manifest, _ = _export_fixture(tmp_path, include_invalid=False)
    target = tmp_path / "target"
    real_append_event = InstallationProfileStore._append_event
    calls = 0

    def fail_once(store, connection, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise InstallationProfileStoreError("mid-claim-failure")
        return real_append_event(store, connection, **kwargs)

    monkeypatch.setattr(InstallationProfileStore, "_append_event", fail_once)
    with pytest.raises(state_migration.YuvinStateMigrationError, match="governance_claim_failed"):
        state_migration.import_canonical_state_export(
            manifest,
            target_state_root=target,
            command_id="import-1",
            recipient_private_key_file=tmp_path / "recipient-private.key",
        )

    profile_database = target / "installation_profile.sqlite3"
    with closing(sqlite3.connect(profile_database)) as connection, connection:
        connection.execute("CREATE TABLE foreign_claim_data (secret TEXT NOT NULL)")
        connection.execute(
            "INSERT INTO foreign_claim_data (secret) VALUES ('foreign-must-survive')"
        )

    with pytest.raises(
        state_migration.YuvinStateMigrationError,
        match="target_state_root_exists",
    ):
        state_migration.import_canonical_state_export(
            manifest,
            target_state_root=target,
            command_id="import-1",
            recipient_private_key_file=tmp_path / "recipient-private.key",
        )

    with closing(sqlite3.connect(profile_database)) as connection:
        assert connection.execute(
            "SELECT secret FROM foreign_claim_data"
        ).fetchone()[0] == "foreign-must-survive"


def test_import_rerun_never_overwrites_foreign_binding_marker(
    tmp_path,
    monkeypatch,
):
    from yuvin.installation_store import InstallationProfileStore, InstallationProfileStoreError
    import yuvin.state_migration as state_migration

    manifest, _ = _export_fixture(tmp_path, include_invalid=False)
    target = tmp_path / "target"
    real_backfill = InstallationProfileStore.backfill_existing_profile

    def fail_before_claim(_store, **_kwargs):
        raise InstallationProfileStoreError("claim-not-started")

    monkeypatch.setattr(InstallationProfileStore, "backfill_existing_profile", fail_before_claim)
    with pytest.raises(state_migration.YuvinStateMigrationError, match="governance_claim_failed"):
        state_migration.import_canonical_state_export(
            manifest,
            target_state_root=target,
            command_id="import-1",
            recipient_private_key_file=tmp_path / "recipient-private.key",
        )

    foreign_marker = target / ".yuvin_installation_binding.json"
    foreign_marker.write_text("foreign-must-survive", encoding="utf-8")
    monkeypatch.setattr(InstallationProfileStore, "backfill_existing_profile", real_backfill)
    with pytest.raises(
        state_migration.YuvinStateMigrationError,
        match="target_state_root_exists",
    ):
        state_migration.import_canonical_state_export(
            manifest,
            target_state_root=target,
            command_id="import-1",
            recipient_private_key_file=tmp_path / "recipient-private.key",
        )

    assert foreign_marker.read_text(encoding="utf-8") == "foreign-must-survive"


def test_import_never_promotes_a_swapped_staged_binding_marker(tmp_path, monkeypatch):
    """The final claim marker must come from the authenticated held payload."""
    from yuvin.installation_store import InstallationProfileStore
    import yuvin.state_migration as state_migration

    manifest, _ = _export_fixture(tmp_path, include_invalid=False)
    target = tmp_path / "target"
    real_read_marker = InstallationProfileStore._read_marker
    swapped = False

    def swap_after_staged_read(store, path):
        nonlocal swapped
        payload = real_read_marker(store, path)
        if path.name == ".yuvin_installation_binding.json.staged" and not swapped:
            displaced = path.with_name(path.name + ".authenticated")
            path.rename(displaced)
            path.write_text('{"foreign":"must-not-publish"}', encoding="utf-8")
            swapped = True
        return payload

    monkeypatch.setattr(InstallationProfileStore, "_read_marker", swap_after_staged_read)
    receipt = state_migration.import_canonical_state_export(
        manifest,
        target_state_root=target,
        command_id="import-1",
        recipient_private_key_file=tmp_path / "recipient-private.key",
    )

    assert receipt["complete_import"] is True
    assert swapped is True
    final_payload = json.loads(
        (target / ".yuvin_installation_binding.json").read_text(encoding="utf-8")
    )
    held_payload = json.loads(
        (target / ".yuvin_installation_binding.json.staged.authenticated").read_text(
            encoding="utf-8"
        )
    )
    assert "foreign" not in final_payload
    assert final_payload == held_payload
    assert final_payload["authority_proof"].startswith("hmac-sha256:")
    assert json.loads(
        (target / ".yuvin_installation_binding.json.staged").read_text(
            encoding="utf-8"
        )
    ) == {"foreign": "must-not-publish"}


@pytest.mark.skipif(os.name == "nt", reason="POSIX descriptor-relative implementation")
def test_posix_export_and_import_use_supported_descriptor_relative_path(tmp_path):
    from yuvin.state_migration import export_legacy_state_root, import_canonical_state_export

    source = tmp_path / "source"
    source.mkdir()
    _create_exportable_action_database(
        source / "action_state.sqlite3",
        include_invalid=False,
    )
    export_root = tmp_path / "exports"

    backup = export_legacy_state_root(
        source,
        export_root=export_root,
        command_id="backup-1",
        recipient_public_key_file=_ensure_x25519_keypair(tmp_path)[0],
    )
    imported = import_canonical_state_export(
        export_root / "backup-1" / "manifest.json",
        target_state_root=tmp_path / "target",
        command_id="import-1",
        recipient_private_key_file=tmp_path / "recipient-private.key",
    )

    assert backup["file_count"] == 1
    assert imported["complete_import"] is True
    assert imported["imported_action_count"] == 1


@pytest.mark.skipif(os.name == "nt", reason="POSIX descriptor-relative implementation")
def test_posix_publish_fsync_failure_disposes_owned_stage(tmp_path, monkeypatch):
    import stat as stat_module
    import yuvin.state_migration as state_migration

    source = tmp_path / "source"
    source.mkdir()
    (source / "operator-secret.txt").write_bytes(b"operator-secret")
    export_root = tmp_path / "exports"
    real_fsync = state_migration.os.fsync

    def fail_directory_fsync(fd):
        if stat_module.S_ISDIR(state_migration.os.fstat(fd).st_mode):
            raise OSError("directory-fsync-failed")
        return real_fsync(fd)

    monkeypatch.setattr(state_migration.os, "fsync", fail_directory_fsync)
    with pytest.raises(
        state_migration.YuvinStateMigrationError,
        match="secure_stage_disposal_unavailable",
    ):
        state_migration.export_legacy_state_root(
            source,
            export_root=export_root,
            command_id="backup-1",
            recipient_public_key_file=_ensure_x25519_keypair(tmp_path)[0],
        )

    assert (export_root / "backup-1").exists()
    assert not (export_root / "backup-1" / "complete.json").exists()
    assert all(
        path.read_bytes() != b"operator-secret"
        for path in export_root.rglob("*")
        if path.is_file()
    )


@pytest.mark.skipif(os.name == "nt", reason="POSIX ciphertext publication")
def test_posix_complete_marker_rename_fault_leaves_ciphertext_only(
    tmp_path,
    monkeypatch,
):
    import yuvin.state_migration as state_migration

    secret = b"preflight-operator-secret"
    source = tmp_path / "source"
    source.mkdir()
    (source / "operator-secret.txt").write_bytes(secret)
    export_root = tmp_path / "exports"
    def fail_complete_marker_publish(*_args, **_kwargs):
        raise OSError("rename-noreplace-unavailable")

    monkeypatch.setattr(
        state_migration,
        "_posix_rename_noreplace",
        fail_complete_marker_publish,
    )
    with pytest.raises(
        state_migration.YuvinStateMigrationError,
        match="export_complete_marker_failed",
    ):
        state_migration.export_legacy_state_root(
            source,
            export_root=export_root,
            command_id="backup-1",
            recipient_public_key_file=_ensure_x25519_keypair(tmp_path)[0],
        )

    assert (export_root / "backup-1").exists()
    assert not (export_root / "backup-1" / "complete.json").exists()
    assert all(
        secret not in path.read_bytes()
        for path in export_root.rglob("*")
        if path.is_file()
    )


@pytest.mark.skipif(os.name == "nt", reason="POSIX ciphertext failure disposal")
def test_posix_late_failure_never_unlinks_named_ciphertext_components(
    tmp_path,
    monkeypatch,
):
    """A faulted opaque bundle is retained without unlinking named components."""
    import yuvin.state_migration as state_migration

    secret = b"posix-stage-operator-secret"
    source = tmp_path / "source"
    source.mkdir()
    (source / "operator-secret.txt").write_bytes(secret)
    export_root = tmp_path / "exports"
    real_write_json = state_migration._CiphertextStage.write_public_json
    real_unlink = state_migration.os.unlink
    unlink_called = False

    def fail_after_secret_copy(stage, path, payload):
        if path.name == "manifest.json":
            raise OSError("late-manifest-fault")
        return real_write_json(stage, path, payload)

    def observe_unlink(path, *args, **kwargs):
        nonlocal unlink_called
        unlink_called = True
        return real_unlink(path, *args, **kwargs)

    monkeypatch.setattr(
        state_migration._CiphertextStage,
        "write_public_json",
        fail_after_secret_copy,
    )
    monkeypatch.setattr(state_migration.os, "unlink", observe_unlink)
    with pytest.raises(state_migration.YuvinStateMigrationError):
        state_migration.export_legacy_state_root(
            source,
            export_root=export_root,
            command_id="backup-1",
            recipient_public_key_file=_ensure_x25519_keypair(tmp_path)[0],
        )

    assert unlink_called is False
    assert (export_root / "backup-1").exists()
    assert not (export_root / "backup-1" / "complete.json").exists()
    assert all(
        secret not in path.read_bytes()
        for path in export_root.rglob("*")
        if path.is_file()
    )


def test_import_existing_unclaimed_receipt_and_database_cannot_claim(
    tmp_path,
    monkeypatch,
):
    from yuvin.installation_store import InstallationProfileStore, InstallationProfileStoreError
    from yuvin.profile_selection import select_installation_profile
    import yuvin.state_migration as state_migration

    manifest, _ = _export_fixture(tmp_path, include_invalid=False)
    owned_target = tmp_path / "owned-target"
    real_backfill = InstallationProfileStore.backfill_existing_profile

    def fail_before_claim(_store, **_kwargs):
        raise InstallationProfileStoreError("claim-not-started")

    monkeypatch.setattr(InstallationProfileStore, "backfill_existing_profile", fail_before_claim)
    with pytest.raises(state_migration.YuvinStateMigrationError, match="governance_claim_failed"):
        state_migration.import_canonical_state_export(
            manifest,
            target_state_root=owned_target,
            command_id="import-1",
            recipient_private_key_file=tmp_path / "recipient-private.key",
        )

    forged_target = tmp_path / "forged-target"
    (forged_target / "receipts").mkdir(parents=True)
    (forged_target / "action_state.sqlite3").write_bytes(
        (owned_target / "action_state.sqlite3").read_bytes()
    )
    (forged_target / "receipts" / "state_migration_receipt.json").write_bytes(
        (owned_target / "receipts" / "state_migration_receipt.json").read_bytes()
    )
    (forged_target / "foreign-added.txt").write_text("foreign", encoding="utf-8")
    monkeypatch.setattr(InstallationProfileStore, "backfill_existing_profile", real_backfill)

    with pytest.raises(
        state_migration.YuvinStateMigrationError,
        match="target_state_root_exists",
    ):
        state_migration.import_canonical_state_export(
            manifest,
            target_state_root=forged_target,
            command_id="import-1",
            recipient_private_key_file=tmp_path / "recipient-private.key",
        )

    assert (forged_target / "foreign-added.txt").read_text(encoding="utf-8") == "foreign"
    selected = select_installation_profile(
        state_root=forged_target,
        environ={},
        created_by_release="test-release",
    )
    assert selected.effective_profile_id == ""


def test_import_existing_unknown_receipt_fields_are_not_read_or_leaked(
    tmp_path,
    monkeypatch,
):
    from yuvin.installation_store import InstallationProfileStore, InstallationProfileStoreError
    import yuvin.state_migration as state_migration

    manifest, _ = _export_fixture(tmp_path, include_invalid=False)
    target = tmp_path / "target"
    real_backfill = InstallationProfileStore.backfill_existing_profile

    def fail_claim(_store, **_kwargs):
        raise InstallationProfileStoreError("private-claim-value")

    monkeypatch.setattr(InstallationProfileStore, "backfill_existing_profile", fail_claim)
    with pytest.raises(state_migration.YuvinStateMigrationError, match="governance_claim_failed"):
        state_migration.import_canonical_state_export(
            manifest,
            target_state_root=target,
            command_id="import-1",
            recipient_private_key_file=tmp_path / "recipient-private.key",
        )

    receipt_path = target / "receipts" / "state_migration_receipt.json"
    payload = json.loads(receipt_path.read_text(encoding="utf-8"))
    payload["credential"] = "must-not-escape"
    receipt_path.write_text(json.dumps(payload), encoding="utf-8")
    monkeypatch.setattr(InstallationProfileStore, "backfill_existing_profile", real_backfill)

    with pytest.raises(state_migration.YuvinStateMigrationError) as exc_info:
        state_migration.import_canonical_state_export(
            manifest,
            target_state_root=target,
            command_id="import-1",
            recipient_private_key_file=tmp_path / "recipient-private.key",
        )
    assert str(exc_info.value) == "target_state_root_exists"
    assert "credential" not in str(exc_info.value)
    assert "must-not-escape" not in str(exc_info.value)


def test_imported_root_selects_governance_from_durable_installation_claim(tmp_path):
    from yuvin.profile_selection import select_installation_profile
    from yuvin.state_migration import import_canonical_state_export

    manifest, _ = _export_fixture(tmp_path, include_invalid=False)
    target = tmp_path / "target"
    import_canonical_state_export(
        manifest,
        target_state_root=target,
        command_id="import-1",
        recipient_private_key_file=tmp_path / "recipient-private.key",
    )

    selected = select_installation_profile(
        state_root=target,
        environ={},
        created_by_release="test-release",
    )
    assert selected.effective_profile_id == "governance"
    assert selected.selection_source == "persisted_installation"
    assert selected.migration_required is False


def test_state_cli_is_explicit_secret_free_and_nonzero_for_partial_import(tmp_path):
    from yuvin.cli import app

    source = tmp_path / "operator-secret-source"
    source.mkdir()
    _create_exportable_action_database(source / "action_state.sqlite3")
    export_root = tmp_path / "operator-secret-exports"
    public_key, private_key = _ensure_x25519_keypair(tmp_path)
    runner = CliRunner()
    exported = runner.invoke(
        app,
        [
            "state",
            "export",
            "--state-root",
            str(source),
            "--export-root",
            str(export_root),
            "--command-id",
            "backup-1",
            "--recipient-public-key-file",
            str(public_key),
        ],
    )

    assert exported.exit_code == 0, exported.output
    assert "operator-secret" not in exported.output
    assert '"source_mutation_count": 0' in exported.output
    imported = runner.invoke(
        app,
        [
            "state",
            "import",
            "--export-manifest",
            str(export_root / "backup-1" / "manifest.json"),
            "--target-state-root",
            str(tmp_path / "operator-secret-target"),
            "--command-id",
            "import-1",
            "--recipient-private-key-file",
            str(private_key),
        ],
    )
    missing = runner.invoke(app, ["state", "export"])
    removed = runner.invoke(app, ["profile-migrate"])

    assert imported.exit_code != 0
    assert '"imported_action_count": 0' in imported.output
    assert '"rejected_record_count": 1' in imported.output
    assert "operator-secret" not in imported.output
    assert not (tmp_path / "operator-secret-target").exists()
    assert missing.exit_code != 0
    assert removed.exit_code != 0
