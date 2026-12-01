import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner


def test_yuvin_public_import_does_not_boot_internal_roots():
    root = Path(__file__).resolve().parents[1]
    code = """
import json
import sys

import yuvin  # noqa: F401

blocked = sorted(
    name
    for name in sys.modules
    if name == "dashboard"
    or name.startswith("dashboard.")
    or name == "core.runtime.daemon"
    or name == "igm.cli"
    or name.startswith("core.universal.company_os")
    or name.startswith("core.universal.sovereign")
    or name.startswith("core.world.topolog")
)
print(json.dumps(blocked))
"""
    completed = subprocess.run(
        [sys.executable, "-c", code],
        cwd=root,
        check=True,
        capture_output=True,
        text=True,
    )

    assert json.loads(completed.stdout.strip() or "[]") == []


def test_yuvin_runtime_uses_canonical_proposal_and_status_services(tmp_path):
    from yuvin.kernel.action_query_service import ActionQueryService
    from yuvin.kernel.action_reader_policy import ActionReaderPolicy
    from tests.test_canonical_action_flow import _build_flow, _candidate, _principal
    from yuvin import YuvinRuntime

    flow, intake, store, _runtime_registry, _executor_registry = _build_flow(tmp_path)
    container = SimpleNamespace(
        governance_profile_id="governance",
        canonical_action_flow_service=flow,
        action_query_service=ActionQueryService(
            store=store,
            descriptor_store=intake._descriptor_store,
            reader_policy=ActionReaderPolicy("required"),
        ),
    )
    runtime = YuvinRuntime.from_container(container)

    accepted = runtime.propose_action(_candidate(), principal=_principal())
    status = runtime.action_status(
        accepted.canonical_action_id,
        tenant_id="tenant-a",
    )

    assert accepted.canonical_state == "PROPOSED"
    assert status.record.state.value == "PROPOSED"
    assert status.identity.action_id == accepted.canonical_action_id
    assert status.state_source == "canonical"


def test_yuvin_runtime_has_no_profile_task_or_direct_execution_api():
    from yuvin import YuvinRuntime

    assert not hasattr(YuvinRuntime, "from_profile")
    assert not hasattr(YuvinRuntime, "run_task")
    assert not hasattr(YuvinRuntime, "execute_action")


def test_yuvin_profile_cli_reports_only_governance():
    from yuvin.cli import app

    result = CliRunner().invoke(
        app,
        ["profile"],
        env={
            "YUVIN_RUNTIME_PROFILE": "legacy_full",
            "IGM_GITHUB_TOKEN": "dummy-token-value",
            "IGM_DATABASE_URL": "postgresql://demo:DUMMY_PASSWORD@localhost/db",
            "IGM_OFFLINE_LEARNING": "0",
        },
    )

    assert result.exit_code == 0
    assert json.loads(result.output) == {
        "profile_id": "governance",
        "schema_version": "yuvin.governance_profile.v1",
    }
    assert "dummy-token-value" not in result.output
    assert "DUMMY_PASSWORD" not in result.output


@pytest.mark.parametrize(
    "name",
    ("RuntimeProfile", "resolve_runtime_profile", "derive_action_state"),
)
def test_yuvin_package_rejects_retired_compatibility_exports(name):
    import yuvin

    with pytest.raises(AttributeError):
        getattr(yuvin, name)


def test_yuvin_public_exports_are_snapshot_stable():
    import yuvin

    assert sorted(yuvin.__all__) == [
        "ActionRecord",
        "ActionState",
        "YuvinRuntime",
    ]
