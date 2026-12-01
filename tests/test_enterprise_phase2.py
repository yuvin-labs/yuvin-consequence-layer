"""Phase 2 backend, atomicity, command-binding, and migration regressions."""
from __future__ import annotations

import base64
import inspect
import os
import sqlite3
import uuid

import pytest
from nacl.public import PrivateKey

from tests.test_action_command_service import (
    _actor,
    _command,
    _parameters,
    _pending_action,
    _target,
)


@pytest.fixture()
def postgres_store():
    psycopg = pytest.importorskip("psycopg")
    from psycopg import sql

    from yuvin.kernel.postgresql_action_state_store import PostgreSQLActionStateStore

    schema = f"yuvin_test_{uuid.uuid4().hex}"
    dsn = os.environ.get(
        "YUVIN_TEST_POSTGRES_DSN",
        "postgresql://yuvin_test:yuvin_test_password@127.0.0.1:5432/"
        "yuvin_test?connect_timeout=3",
    )
    try:
        store = PostgreSQLActionStateStore(
            dsn,
            schema=schema,
            allow_test_time_override=True,
        )
    except psycopg.OperationalError as exc:
        pytest.skip(f"PostgreSQL conformance server unavailable: {exc}")
    try:
        yield store
    finally:
        store.close()
        with psycopg.connect(dsn, autocommit=True) as connection:
            connection.execute(
                sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema))
            )


def test_postgres_effect_methods_accept_atomic_artifact_materializations(postgres_store):
    for method_name in (
        "transition_action_v2",
        "reserve_consequence_and_transition_v2",
        "prepare_execution_attempt_and_transition_v2",
    ):
        signature = inspect.signature(getattr(postgres_store, method_name))
        assert "artifact_materializations" in signature.parameters
        assert "artifact_registry" in signature.parameters


def test_postgres_artifact_registry_writes_on_the_canonical_transaction(postgres_store):
    from yuvin.kernel.action_lifecycle import (
        ActionState,
        ArtifactKind,
        ArtifactRef,
        TransitionEvidence,
    )
    from yuvin.kernel.action_proposal_intake_contracts import sha256_payload
    from yuvin.kernel.action_transition_service import TransitionActionCommand
    from yuvin.kernel.postgresql_support_stores import (
        PostgreSQLActionArtifactRegistry,
    )

    registry = PostgreSQLActionArtifactRegistry(postgres_store)
    payload = {"decision": "admitted"}
    ref = ArtifactRef(
        tenant_id="tenant-pg",
        kind=ArtifactKind.EVIDENCE_DECISION,
        artifact_id="artifact-pg",
        subject_action_id="action-pg",
        content_sha256=sha256_payload(payload),
    )
    command = TransitionActionCommand(
        tenant_id="tenant-pg",
        action_id="action-pg",
        expected_state=ActionState.PROPOSED,
        expected_state_version=1,
        to_state=ActionState.EVIDENCE_VERIFIED,
        command_id="command-pg",
        reason_code="evidence_admitted",
        evidence=TransitionEvidence(refs=(ref,)),
    )
    with postgres_store._transaction() as connection:
        postgres_store._persist_transition_artifact_materializations_on_connection(
            connection,
            command=command,
            artifact_materializations=((ref, payload),),
            artifact_registry=registry,
        )
        row = connection.execute(
            """
            SELECT content_sha256, payload_json
              FROM action_artifacts_v1
             WHERE tenant_id = %s AND artifact_kind = %s
               AND artifact_id = %s AND subject_action_id = %s
            """,
            (ref.tenant_id, ref.kind.value, ref.artifact_id, ref.subject_action_id),
        ).fetchone()
    assert row is not None
    assert row["content_sha256"] == ref.content_sha256


def test_readback_transition_and_attempt_resolution_are_atomic(tmp_path, monkeypatch):
    from yuvin.kernel.action_lifecycle import ConnectorAttemptStatus
    from yuvin.kernel.action_state_store import SQLiteActionStateStore

    original = SQLiteActionStateStore._update_connector_attempt_status_on_connection

    def injected_failure(self, connection, **kwargs):
        if kwargs.get("to_status") == ConnectorAttemptStatus.READBACK_RESOLVED:
            raise RuntimeError("injected attempt-resolution failure")
        return original(self, connection, **kwargs)

    monkeypatch.setattr(
        SQLiteActionStateStore,
        "_update_connector_attempt_status_on_connection",
        injected_failure,
    )

    from tests.test_canonical_action_flow import (
        test_canonical_flow_is_the_one_durable_path_from_proposal_to_verified,
    )

    with pytest.raises(RuntimeError, match="injected attempt-resolution failure"):
        test_canonical_flow_is_the_one_durable_path_from_proposal_to_verified(tmp_path)

    database = tmp_path / "canonical-flow.sqlite3"
    with sqlite3.connect(database) as connection:
        action = connection.execute(
            "SELECT state, state_version FROM action_records_v2"
        ).fetchone()
        attempt = connection.execute(
            "SELECT dispatch_status FROM connector_attempts_v2"
        ).fetchone()
    assert action is not None
    assert action[0] != "VERIFIED"
    assert attempt is not None
    assert attempt[0] == "READBACK_REQUIRED"


def test_reserved_command_binding_rejects_changed_request():
    from yuvin.kernel.action_command_journal import InMemoryActionCommandJournal
    from yuvin.kernel.action_command_service import ActionCommandError, ActionCommandService
    from yuvin.kernel.action_descriptor_store import InMemoryActionDescriptorStore

    transition, resolver, identity = _pending_action()
    descriptors = InMemoryActionDescriptorStore()
    descriptors.bind_descriptor(identity, target=_target(), parameters=_parameters())

    class CrashReplaceJournal(InMemoryActionCommandJournal):
        def __init__(self):
            super().__init__()
            self.fail_once = True

        def replace_result(self, **kwargs):
            if self.fail_once:
                self.fail_once = False
                raise RuntimeError("injected journal completion failure")
            return super().replace_result(**kwargs)

    journal = CrashReplaceJournal()
    service = ActionCommandService(
        transition_service=transition,
        artifact_resolver=resolver,
        descriptor_store=descriptors,
        command_journal=journal,
    )
    with pytest.raises(RuntimeError, match="injected journal completion failure"):
        service.handle(_command("approve", command_id="reserved-command"))

    retried = ActionCommandService(
        transition_service=transition,
        artifact_resolver=resolver,
        descriptor_store=descriptors,
        command_journal=journal,
    )
    with pytest.raises(ActionCommandError) as exc:
        retried.handle(
            _command("deny", command_id="reserved-command", actor=_actor("viewer"))
        )
    assert exc.value.code == "command_id_conflict"

    replayed = retried.handle(_command("approve", command_id="reserved-command"))
    assert replayed.idempotent_replay is True
    assert replayed.status == "approve_accepted"


def test_canonical_projection_migration_from_ordinary_app_database(tmp_path):
    from fastapi.testclient import TestClient

    from yuvin.app import create_yuvin_app
    from yuvin.app_settings import YuvinAppSettings
    from yuvin.state_migration import (
        export_canonical_state_projection,
        import_canonical_state_export,
    )

    source = tmp_path / "source"
    settings = YuvinAppSettings.resolve(
        {"state_root": str(source)},
        environ={},
    )
    app = create_yuvin_app(settings)
    with TestClient(app):
        pass

    key = PrivateKey.generate()
    public_key_file = tmp_path / "recipient.pub"
    private_key_file = tmp_path / "recipient.priv"
    public_key_file.write_bytes(base64.b64encode(bytes(key.public_key)))
    private_key_file.write_bytes(base64.b64encode(bytes(key)))

    export_root = tmp_path / "export"
    export_command = "canonical-projection-export"
    export_canonical_state_projection(
        source,
        export_root=export_root,
        command_id=export_command,
        recipient_public_key_file=public_key_file,
    )
    manifest = export_root / export_command / "manifest.json"
    target = tmp_path / "target"
    receipt = import_canonical_state_export(
        manifest,
        target_state_root=target,
        command_id="canonical-projection-import",
        recipient_private_key_file=private_key_file,
    )
    assert receipt["complete_import"] is True
    assert receipt["rejected_record_count"] == 0
    assert target.is_dir()
