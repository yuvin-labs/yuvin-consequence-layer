from __future__ import annotations

from dataclasses import replace
import os
import uuid

import pytest

from tests.test_consequence_assurance_profiles import _contract, _profile


def _postgres_dsn() -> str:
    return os.environ.get(
        "YUVIN_TEST_POSTGRES_DSN",
        "postgresql://yuvin_test:yuvin_test_password@127.0.0.1:55432/"
        "yuvin_test?connect_timeout=2",
    )


def test_default_postgres_fixture_dsn_has_bounded_connect_timeout(monkeypatch):
    monkeypatch.delenv("YUVIN_TEST_POSTGRES_DSN", raising=False)

    assert _postgres_dsn().endswith("?connect_timeout=2")


@pytest.fixture()
def postgres_store():
    psycopg = pytest.importorskip("psycopg")
    from psycopg import sql

    from yuvin.kernel.postgresql_action_state_store import PostgreSQLActionStateStore

    schema = f"yuvin_test_{uuid.uuid4().hex}"
    dsn = _postgres_dsn()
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


class _RecordingTransaction:
    def __init__(self, connection):
        self.connection = connection

    def __enter__(self):
        return self.connection

    def __exit__(self, exc_type, exc_value, traceback):
        return False


class _RecordingConnection:
    def __init__(self):
        self.calls = []

    def execute(self, statement, parameters=None):
        self.calls.append((str(statement), parameters))


def test_postgresql_profile_store_creates_tables_in_the_supplied_canonical_store():
    from yuvin.kernel.postgresql_action_state_store import (
        PostgreSQLActionStateStore,
    )
    from yuvin.kernel.postgresql_consequence_assurance_profiles import (
        PostgreSQLConsequenceAssuranceProfileStore,
    )

    connection = _RecordingConnection()

    class RecordingPostgreSQLActionStateStore(PostgreSQLActionStateStore):
        def __init__(self):
            pass

        def _transaction(self):
            return _RecordingTransaction(connection)

    store = RecordingPostgreSQLActionStateStore()
    profiles = PostgreSQLConsequenceAssuranceProfileStore(store)

    assert profiles.state_store is store
    statements = "\n".join(statement for statement, _ in connection.calls)
    assert "consequence_assurance_profile_revisions_v1" in statements
    assert "consequence_assurance_profile_active_v1" in statements
    assert "action_assurance_profile_bindings_v1" in statements
    assert "consequence_assurance_profile_store_v1" in statements
    assert "sqlite" not in statements.lower()
    with pytest.raises(TypeError, match="postgresql_state_store_required"):
        PostgreSQLConsequenceAssuranceProfileStore(object())


def test_postgresql_profile_store_is_a_dedicated_shared_store_contract():
    from yuvin.kernel.postgresql_consequence_assurance_profiles import (
        PostgreSQLConsequenceAssuranceProfileStore,
    )

    assert PostgreSQLConsequenceAssuranceProfileStore.__name__ == (
        "PostgreSQLConsequenceAssuranceProfileStore"
    )


def test_postgresql_profile_store_uses_the_canonical_pool_and_exact_scope(
    postgres_store,
):
    from yuvin.kernel.postgresql_consequence_assurance_profiles import (
        PostgreSQLConsequenceAssuranceProfileStore,
    )

    store = PostgreSQLConsequenceAssuranceProfileStore(postgres_store)
    profile = _profile()
    assert store.state_store is postgres_store
    assert store.activate(profile) == profile
    assert (
        PostgreSQLConsequenceAssuranceProfileStore(postgres_store)
        .resolve_active_for_contract(
            tenant_id="tenant-a",
            environment_id="sandbox",
            contract=_contract(),
        )
        == profile
    )
    with pytest.raises(ValueError, match="active_profile_missing"):
        store.resolve_active_for_contract(
            tenant_id="tenant-a",
            environment_id="production",
            contract=_contract(),
        )

    with postgres_store._transaction() as connection:
        tables = {
            row["table_name"]
            for row in connection.execute(
                """
                SELECT table_name
                  FROM information_schema.tables
                 WHERE table_schema = current_schema()
                   AND table_name IN (
                       'consequence_assurance_profile_revisions_v1',
                       'consequence_assurance_profile_active_v1',
                       'action_assurance_profile_bindings_v1'
                   )
                """
            ).fetchall()
        }
    assert tables == {
        "consequence_assurance_profile_revisions_v1",
        "consequence_assurance_profile_active_v1",
        "action_assurance_profile_bindings_v1",
    }


def test_postgresql_profile_store_keeps_revisions_and_action_bindings_immutable(
    postgres_store,
):
    from yuvin.kernel.consequence_assurance_profiles import (
        ActionAssuranceProfileBindingV1,
        ConsequenceAssuranceProfileV1,
    )
    from yuvin.kernel.postgresql_consequence_assurance_profiles import (
        PostgreSQLConsequenceAssuranceProfileStore,
    )

    store = PostgreSQLConsequenceAssuranceProfileStore(postgres_store)
    first = _profile()
    store.activate(first)
    binding = ActionAssuranceProfileBindingV1.issue(
        tenant_id="tenant-a",
        action_id="act-1",
        profile=first,
        contract=_contract(),
    )
    assert store.bind_action(binding) == binding
    assert store.binding_for_action(tenant_id="tenant-a", action_id="act-1") == binding
    assert store.bind_action(binding) == binding

    forged_same_revision = ConsequenceAssuranceProfileV1.issue(
        **{
            **first.to_dict(),
            "guard_decision_required": False,
            "profile_hash": "",
        }
    )
    with pytest.raises(ValueError, match="revision_identity_drift"):
        store.activate(forged_same_revision)

    replacement_profile = ConsequenceAssuranceProfileV1.issue(
        **{
            **first.to_dict(),
            "revision_id": "2",
            "profile_hash": "",
        }
    )
    store.activate(replacement_profile)
    replacement = ActionAssuranceProfileBindingV1.issue(
        tenant_id="tenant-a",
        action_id="act-1",
        profile=replacement_profile,
        contract=_contract(),
    )
    with pytest.raises(ValueError, match="action_binding_replacement_forbidden"):
        store.bind_action(replacement)

    with pytest.raises(ValueError, match="profile_revision_missing"):
        store.bind_action(
            replace(
                binding,
                action_id="act-2",
                profile_revision_id="does-not-exist",
                binding_hash="",
            )
        )
