import json
import subprocess
import sys

import pytest
from typer.testing import CliRunner


def _invoke(arguments):
    from yuvin.decision.cli import app
    return CliRunner().invoke(app, arguments)


def test_offline_demo_inspect_train_evaluate_roundtrip(tmp_path):
    dataset_path, model_path, report_path = (tmp_path / name for name in ('dataset.json', 'model.json', 'report.json'))
    demo = _invoke(['demo-dataset', '--output', str(dataset_path)])
    assert demo.exit_code == 0, demo.output
    assert json.loads(demo.output)['synthetic'] is True
    dataset = json.loads(dataset_path.read_text())
    case_path = tmp_path / 'case.json'
    case_path.write_text(json.dumps(dataset['rows'][-1]['case']))
    inspect = _invoke(['inspect', '--case-file', str(case_path)])
    assert inspect.exit_code == 0, inspect.output
    assert json.loads(inspect.output)['advisory_only'] is True
    pytest.importorskip('sklearn')
    train = _invoke(['train', '--dataset', str(dataset_path), '--output-model', str(model_path), '--max-depth', '3'])
    assert train.exit_code == 0, train.output
    assert json.loads(train.output)['synthetic'] is True
    modeled = _invoke(['inspect', '--case-file', str(case_path), '--model', str(model_path)])
    assert modeled.exit_code == 0 and json.loads(modeled.output)['model_status'] == 'used'
    evaluated = _invoke(['evaluate', '--dataset', str(dataset_path), '--model', str(model_path), '--output-report', str(report_path)])
    assert evaluated.exit_code == 0, evaluated.output
    report = json.loads(evaluated.output)
    assert report == json.loads(report_path.read_text())
    assert report['schema_version'] == 'yuvin.decision.evaluation.v1'
    assert report['train_count'] == 46 and report['test_count'] == 23
    assert set(report['strategies']) == {'runbook', 'model'}
    assert report['supplied_model']['declared_training_count'] == 46


@pytest.mark.parametrize('command,option,content,code', [
    ('inspect', '--case-file', b'{', 'invalid_json'),
    ('inspect', '--case-file', b' ' * (1024 * 1024 + 1), 'case_too_large'),
    ('evaluate', '--dataset', b' ' * (8 * 1024 * 1024 + 1), 'dataset_too_large'),
    ('evaluate', '--dataset', b'{}', 'missing_fields'),
], ids=['malformed-case', 'oversized-case', 'oversized-dataset', 'missing-dataset-fields'])
def test_cli_bounded_input_errors_are_stable_json(tmp_path, command, option, content, code):
    path = tmp_path / 'private-local-file.json'
    path.write_bytes(content)
    result = _invoke([command, option, str(path)])
    assert result.exit_code != 0
    error = json.loads(result.output)
    assert error['schema_version'] == 'yuvin.decision.error.v1'
    assert error['error'] == code
    assert str(path) not in result.output


def test_cli_refuses_existing_output_unless_explicit_overwrite(tmp_path):
    output = tmp_path / 'dataset.json'
    output.write_bytes(b'preserve me')
    refused = _invoke(['demo-dataset', '--output', str(output)])
    assert refused.exit_code != 0 and json.loads(refused.output)['error'] == 'output_exists'
    assert output.read_bytes() == b'preserve me'
    replaced = _invoke(['demo-dataset', '--output', str(output), '--overwrite'])
    assert replaced.exit_code == 0
    assert json.loads(output.read_text())['dataset_id'].startswith('synthetic')
    assert list(tmp_path.glob('.decision-*')) == []


def test_cli_reports_missing_model_without_paths(tmp_path):
    from yuvin.decision.fixtures import make_demo_dataset
    case = tmp_path / 'case.json'
    case.write_text(json.dumps(make_demo_dataset().rows[0].case.to_dict()))
    result = _invoke(['inspect', '--case-file', str(case), '--model', str(tmp_path / 'missing.json')])
    assert result.exit_code != 0 and json.loads(result.output)['error'] == 'file_read_failed'


@pytest.mark.parametrize('depth', ['0', '17', 'not-a-number'])
def test_train_invalid_depth_has_stable_json_error(tmp_path, depth):
    dataset = tmp_path / 'dataset.json'
    assert _invoke(['demo-dataset', '--output', str(dataset)]).exit_code == 0
    result = _invoke(['train', '--dataset', str(dataset), '--output-model', str(tmp_path / 'model.json'), '--max-depth', depth])
    assert result.exit_code != 0
    assert json.loads(result.output)['error'] == 'invalid_integer'
    assert not (tmp_path / 'model.json').exists()


@pytest.mark.parametrize('command', ['train', 'evaluate'])
def test_every_cli_writer_refuses_existing_then_overwrites(tmp_path, command):
    dataset, output = tmp_path / 'dataset.json', tmp_path / 'output.json'
    assert _invoke(['demo-dataset', '--output', str(dataset)]).exit_code == 0
    if command == 'train':
        pytest.importorskip('sklearn')
    output.write_bytes(b'unchanged')
    option = '--output-model' if command == 'train' else '--output-report'
    arguments = [command, '--dataset', str(dataset), option, str(output)]
    refused = _invoke(arguments)
    assert refused.exit_code != 0 and json.loads(refused.output)['error'] == 'output_exists'
    assert output.read_bytes() == b'unchanged'
    written = _invoke([*arguments, '--overwrite'])
    assert written.exit_code == 0
    assert json.loads(output.read_text())['schema_version'].startswith('yuvin.decision.')
    assert list(tmp_path.glob('.decision-*')) == []


def test_train_without_optional_dependency_reports_install_extra(tmp_path):
    dataset = tmp_path / 'dataset.json'
    assert _invoke(['demo-dataset', '--output', str(dataset)]).exit_code == 0
    code = '''
import importlib.abc, sys
class BlockTraining(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname == 'sklearn' or fullname.startswith('sklearn.'):
            raise ModuleNotFoundError('blocked optional dependency')
sys.meta_path.insert(0, BlockTraining())
from yuvin.decision.cli import app
app()
'''
    result = subprocess.run([sys.executable, '-c', code, 'train', '--dataset', str(dataset), '--output-model', str(tmp_path / 'model.json')], capture_output=True, text=True)
    assert result.returncode != 0
    assert json.loads(result.stdout)['error'] == 'decision_training_requires_install_yuvin_decision_extra'
    assert not (tmp_path / 'model.json').exists()


def test_module_and_root_registration_do_not_import_sklearn(tmp_path):
    run = subprocess.run([sys.executable, '-m', 'yuvin.decision', 'demo-dataset', '--output', str(tmp_path / 'demo.json')], capture_output=True, text=True)
    assert run.returncode == 0, run.stderr
    probe = subprocess.run([sys.executable, '-c',
        "import sys; from typer.testing import CliRunner; from yuvin.cli import app; r=CliRunner().invoke(app,['decisions','--help']); assert r.exit_code == 0, r.output; assert not any(k == 'sklearn' or k.startswith('sklearn.') for k in sys.modules)"], capture_output=True, text=True)
    assert probe.returncode == 0, probe.stderr
