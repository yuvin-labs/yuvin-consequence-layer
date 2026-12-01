"""Behavioral qualification from a built wheel outside the source checkout."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


INSTALLED_SMOKE = r'''
import importlib.abc
import json
import os
from pathlib import Path
import sys
from types import SimpleNamespace

class NoTrainingImports(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname == 'sklearn' or fullname.startswith('sklearn.'):
            raise AssertionError('Runtime attempted to import scikit-learn')
sys.meta_path.insert(0, NoTrainingImports())

from fastapi import FastAPI
from fastapi.testclient import TestClient
from typer.testing import CliRunner
import yuvin
from yuvin.app import create_yuvin_app
from yuvin.decision.cli import app as decisions_app
from yuvin.decision.features import FEATURE_NAMES, FEATURE_VERSION
from yuvin.decision.fixtures import make_demo_dataset
from yuvin.decision.model import MODEL_SCHEMA_VERSION, model_digest
from yuvin.kernel.action_command_contracts import TrustedActionPrincipal
from yuvin.kernel.action_lifecycle import ActionIdentity
from yuvin.kernel.action_read_models import CanonicalActionView
from yuvin.kernel.action_transition_service import StoredActionRecord
from yuvin.operator.routes.actions_v2 import router
from yuvin.operator.services import YuvinOperatorServices

target = Path(os.environ['DECISION_INSTALLED_TARGET']).resolve()
assert Path(yuvin.__file__).resolve().is_relative_to(target)
for name, module in tuple(sys.modules.items()):
    if name == 'yuvin' or name.startswith('yuvin.'):
        assert Path(module.__file__).resolve().is_relative_to(target), name

dataset = make_demo_dataset()
case = next(row.case for row in dataset.test_rows if row.case.canonical_state == 'READBACK_PENDING')
Path('case.json').write_text(json.dumps(case.to_dict()), encoding='utf-8')
payload = {'schema_version': MODEL_SCHEMA_VERSION, 'feature_version': FEATURE_VERSION,
           'feature_names': list(FEATURE_NAMES), 'classes': ['inspect_attempt'],
           'nodes': [{'feature_index': None, 'threshold': None, 'left': None,
                      'right': None, 'scores': [1.0]}],
           'training_count': 1, 'dataset_digest': 'a' * 64}
payload['model_digest'] = model_digest(payload)
Path('model.json').write_text(json.dumps(payload), encoding='utf-8')
result = CliRunner().invoke(decisions_app, ['inspect', '--case-file', 'case.json', '--model', 'model.json'])
assert result.exit_code == 0, result.output
decision = json.loads(result.output)
assert decision['model_status'] == 'used'
assert decision['recommended_step']['step_id'] == 'inspect_attempt'
assert decision['retry_new_effect_blocked'] is True
assert decision['advisory_only'] is True
assert all(decision[key] is False for key in ('can_authorize', 'can_execute', 'can_verify'))

app = create_yuvin_app()
endpoint = '/api/v2/action-cases/installed-fixture/investigation'
with TestClient(app) as client:
    anonymous = client.get(endpoint)
    assert anonymous.status_code == 401, anonymous.text
    app.state.yuvin_trusted_principal = TrustedActionPrincipal(
        tenant_id='fixture-tenant', principal_id='fixture-reader', roles=('viewer',))
    missing = client.get(endpoint)
    assert missing.status_code == 404 and missing.json()['detail']['error'] == 'action_query_error'

# A successful installed route read uses a synthetic immutable projection and a
# query-only service. No command service or provider is available in this fixture.
identity = ActionIdentity(tenant_id='fixture-tenant', action_id='installed-fixture',
    process_id='fixture-process', proposal_id='fixture-proposal', action_type='issue_refund',
    requested_by_principal_id='fixture-reader', scope_id='fixture-scope',
    target_hash='sha256:' + 'b' * 64, parameters_hash='sha256:' + 'c' * 64,
    intent_fingerprint='fixture-intent')
view = CanonicalActionView(record=StoredActionRecord(identity, 'READBACK_PENDING', 7))
before = view.to_dict()
queries = []
def get_action(*, tenant_id, action_id):
    queries.append((tenant_id, action_id))
    assert (tenant_id, action_id) == ('fixture-tenant', 'installed-fixture')
    return view
fixture = FastAPI()
fixture.state.yuvin_trusted_principal = app.state.yuvin_trusted_principal
fixture.state.yuvin_operator_services = YuvinOperatorServices(
    action_services=SimpleNamespace(query=SimpleNamespace(get_action=get_action)),
    proposal_intake_service=None, canonical_action_flow_service=None,
    product_control_plane=None, consequence_passport_service=None,
    principal_provider=lambda request: fixture.state.yuvin_trusted_principal)
fixture.include_router(router)
with TestClient(fixture) as client:
    response = client.get(endpoint + '?tenant_id=untrusted')
    assert response.status_code == 200, response.text
    projection = response.json()['data']
    assert projection['read_only'] is True and projection['writer'] == 'none'
    assert projection['case']['state_version'] == 7
    assert projection['case']['connector_id'] == 'unknown'
    assert projection['decision']['can_execute'] is False
assert view.to_dict() == before and len(queries) == 1
assert not any(name == 'sklearn' or name.startswith('sklearn.') for name in sys.modules)
print(json.dumps({'runtime_source': str(Path(yuvin.__file__).resolve()),
    'installed_target_verified': True, 'sklearn_import_blocked': True,
    'model_status': decision['model_status'], 'new_effect_retry_blocked': True,
    'full_app_anonymous_status': anonymous.status_code,
    'full_app_authenticated_missing_status': missing.status_code,
    'synthetic_projection_status': response.status_code, 'synthetic_projection_unchanged': True}))
'''


def qualify_installed_decision(wheel: Path, evidence: Path) -> dict:
    """Reusable by the persistent local release qualification report."""
    with tempfile.TemporaryDirectory(prefix="yuvin-decision-installed-") as temporary:
        return _qualify_installed_decision(wheel, evidence, Path(temporary))


def _qualify_installed_decision(wheel: Path, evidence: Path, isolated: Path) -> dict:
    evidence.mkdir(parents=True, exist_ok=True)
    target, outside = isolated / "installed", isolated / "outside"
    outside.mkdir()
    env = dict(os.environ)
    env.pop("YUVIN_DECISION_MODEL_PATH", None)
    env["PYTHONPATH"] = str(target.resolve())
    env["DECISION_INSTALLED_TARGET"] = str(target.resolve())
    env["YUVIN_STATE_DIR"] = str((outside / "state").resolve())
    env["PYTHONIOENCODING"] = "utf-8"
    commands = []

    def run(name, command):
        result = subprocess.run(command, cwd=outside, env=env, capture_output=True,
                                encoding="utf-8", errors="replace", timeout=180)
        (evidence / f"{name}.stdout.log").write_text(result.stdout, encoding="utf-8")
        (evidence / f"{name}.stderr.log").write_text(result.stderr, encoding="utf-8")
        commands.append({"name": name, "command": command, "exit_code": result.returncode})
        assert result.returncode == 0, f"{name}: {result.stdout}\n{result.stderr}"
        return result.stdout

    run("install", [sys.executable, "-m", "pip", "install", "--no-deps", "--target",
                    str(target.resolve()), str(wheel.resolve())])
    smoke = json.loads(run("runtime", [sys.executable, "-c", INSTALLED_SMOKE]).splitlines()[-1])
    # A sitecustomize blocker also covers fresh module and console-script processes.
    (target / "sitecustomize.py").write_text(
        "import importlib.abc,sys\n"
        "class Block(importlib.abc.MetaPathFinder):\n"
        " def find_spec(self,name,path=None,target=None):\n"
        "  if name == 'sklearn' or name.startswith('sklearn.'):\n"
        "   raise AssertionError('Unexpected training import')\n"
        "sys.meta_path.insert(0,Block())\n", encoding="utf-8")
    module = json.loads(run("module-inspect", [sys.executable, "-m", "yuvin.decision", "inspect",
                       "--case-file", "case.json", "--model", "model.json"]))
    assert module["model_status"] == "used" and module["can_verify"] is False
    entry = target / "bin" / ("yuvin.exe" if os.name == "nt" else "yuvin")
    cli = json.loads(run("console-inspect", [str(entry.resolve()), "decisions", "inspect",
                    "--case-file", "case.json", "--model", "model.json"]))
    assert cli == module
    report = {"smoke": smoke, "commands": commands}
    (evidence / "qualification.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


def test_built_decision_package_runs_without_training_imports(tmp_path):
    from scripts.build_yuvin_release import build_release_manifest

    artifacts = tmp_path / "artifacts"
    manifest = build_release_manifest(source_mode="worktree", evidence_dir=artifacts)
    assert manifest["failure_count"] == 0, manifest["failures"]
    for kind in ("wheel", "sdist"):
        paths = set(manifest["python_artifact_manifest"][kind]["content_paths"])
        assert {"yuvin/decision/__main__.py", "yuvin/decision/cli.py",
                "yuvin/decision/integration.py", "yuvin/decision/model.py"} <= paths
    wheel = artifacts / manifest["python_artifact_manifest"]["wheel"]["relative_path"]
    report = qualify_installed_decision(wheel, tmp_path / "decision-smoke")
    assert report["smoke"]["installed_target_verified"] is True
