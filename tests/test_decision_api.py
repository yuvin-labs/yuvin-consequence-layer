import json
from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from tests.test_yuvin_actions_v1_api import _headers, _services, _trusted_principal


def _client(principal=None, model_path=None):
    from yuvin.operator.routes.actions_v2 import router
    from yuvin.operator.services import YuvinOperatorServices

    app = FastAPI()
    services = _services()
    app.state.yuvin_operator_services = YuvinOperatorServices(
        action_services=services, proposal_intake_service=None,
        canonical_action_flow_service=None, product_control_plane=None,
        consequence_passport_service=None, principal_provider=lambda _request: principal,
    )
    if principal is not None:
        app.state.yuvin_trusted_principal = principal
    app.state.yuvin_settings = SimpleNamespace(decision_model_path=model_path)
    app.include_router(router)
    return TestClient(app), services


def test_investigation_requires_trusted_principal_not_identity_headers():
    client, _ = _client()
    response = client.get('/api/v2/action-cases/action-1/investigation', headers=_headers())
    assert response.status_code == 401
    assert response.json()['detail']['error'] == 'trusted_principal_required'


def test_investigation_is_tenant_scoped_even_with_override_query():
    client, _ = _client(_trusted_principal(tenant_id='other'))
    response = client.get('/api/v2/action-cases/action-1/investigation?tenant_id=tenant-1', headers=_headers())
    assert response.status_code == 404
    assert response.json()['detail']['error'] == 'action_query_error'


def test_investigation_preserves_canonical_identity_version_and_all_store_counts():
    client, services = _client(_trusted_principal())
    before = services.query.get_action(tenant_id='tenant-1', action_id='action-1').to_dict()
    before_count = len(services.query.list_actions(tenant_id='tenant-1').actions)
    started = datetime.now(timezone.utc)
    response = client.get('/api/v2/action-cases/action-1/investigation')
    assert response.status_code == 200
    envelope = response.json()
    assert envelope['schema_version'] == 'yuvin.api.v2.investigation.v1'
    data = envelope['data']
    assert data['read_only'] is True and data['writer'] == 'none'
    case, decision = data['case'], data['decision']
    assert case['case_id'] == 'action-1'
    assert case['tenant_id'] == 'tenant-1' and case['action_id'] == 'action-1'
    assert case['canonical_state'] == 'PENDING_APPROVAL' and case['state_version'] == 3
    assert case['action_type'] == 'create_github_issue' and case['connector_id'] == 'unknown'
    assert 'connector_identity_unavailable' in decision['reason_codes']
    assert any('bound connector' in question for question in decision['unresolved_questions'])
    assert datetime.fromisoformat(case['as_of'].replace('Z', '+00:00')) >= started
    assert case['as_of'] == decision['as_of'] == envelope['generated_at']
    for key in ('case_id', 'tenant_id', 'action_id', 'canonical_state', 'state_version'):
        assert decision[key] == case[key]
    assert decision['advisory_only'] is True
    assert all(decision[name] is False for name in ('can_authorize', 'can_execute', 'can_verify'))
    assert decision['recommended_step']['step_id'] == 'inspect_authority'
    after = services.query.get_action(tenant_id='tenant-1', action_id='action-1').to_dict()
    assert after == before
    assert len(services.query.list_actions(tenant_id='tenant-1').actions) == before_count


@pytest.mark.parametrize('configured', ['missing', 'malformed', 'oversized'])
def test_invalid_admin_model_falls_back_without_path_or_request_override(tmp_path, configured):
    secret_path = tmp_path / 'private-operator-model.json'
    if configured == 'malformed':
        secret_path.write_text('{private-secret', encoding='utf-8')
    elif configured == 'oversized':
        secret_path.write_bytes(b' ' * (512 * 1024 + 1))
    client, _ = _client(_trusted_principal(), secret_path)
    response = client.get('/api/v2/action-cases/action-1/investigation?model_path=attacker&observations=present')
    assert response.status_code == 200
    decision = response.json()['data']['decision']
    assert decision['strategy'] == 'runbook' and decision['model_status'] == 'invalid'
    assert str(secret_path) not in response.text and 'private-secret' not in response.text


@pytest.mark.parametrize('state', ['READBACK_PENDING', 'VERIFIED', 'COMPENSATED'])
def test_projection_never_invents_provider_or_no_effect_witnesses(state):
    from yuvin.decision.integration import case_from_view

    services = _services()
    view = services.query.get_action(tenant_id='tenant-1', action_id='action-1')
    view = replace(view, record=replace(view.record, state=state), proof_hold_open=True)
    case = case_from_view(view, as_of='2026-10-14T23:59:59Z')
    observations = {item.kind: item for item in case.observations}
    assert observations['descriptor'].status == 'present'
    assert observations['proof_hold'].status == 'present'
    for kind in ('attempt', 'readback', 'evidence', 'authority'):
        assert observations[kind].status == 'unknown'
    assert 'no_effect' not in json.dumps(case.to_dict()).lower()
    assert case.deadline_at is None


def test_decision_model_setting_is_immutable_admin_config_and_redacted(tmp_path):
    from yuvin.app_settings import YuvinAppSettings

    model_path = tmp_path / 'private-model.json'
    settings = YuvinAppSettings.resolve({'state_root': str(tmp_path / 'state')},
        environ={'YUVIN_DECISION_MODEL_PATH': str(model_path)})
    assert settings.decision_model_path == model_path
    assert str(model_path) not in json.dumps(settings.diagnostic_dict())
    with pytest.raises(FrozenInstanceError):
        settings.decision_model_path = None
    override = YuvinAppSettings.resolve({'state_root': str(tmp_path / 'state'), 'decision_model_path': ''},
        environ={'YUVIN_DECISION_MODEL_PATH': str(model_path)})
    assert override.decision_model_path is None
