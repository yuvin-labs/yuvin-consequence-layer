"""Offline advisory files; training dependencies load only inside train_model."""
from __future__ import annotations

import json
from pathlib import Path

import typer

from .contracts import CASE_JSON_MAX_BYTES, DecisionValidationError, InvestigationCase
from .dataset import _load_json, load_dataset
from .evaluation import evaluate_dataset
from .fixtures import DEMO_DATASET_ID, make_demo_dataset
from .model import load_model
from .runbook import recommend
from .training import train_model, write_json_atomic

app = typer.Typer(name='decisions', help='Offline advisory investigation, training, and evaluation.')


def _echo(payload: dict) -> None:
    typer.echo(json.dumps(payload, indent=2, sort_keys=True, allow_nan=False))


def _error(exc: DecisionValidationError) -> None:
    _echo({'schema_version': 'yuvin.decision.error.v1', 'error': exc.code,
           'advisory_only': True, 'can_authorize': False, 'can_execute': False, 'can_verify': False})
    raise typer.Exit(2)


@app.command('demo-dataset')
def demo_dataset(
    output: Path = typer.Option(..., '--output'),
    overwrite: bool = typer.Option(False, '--overwrite'),
) -> None:
    """Write deterministic synthetic adjudication examples."""
    try:
        dataset = make_demo_dataset()
        write_json_atomic(output, dataset.to_dict(), overwrite=overwrite)
        _echo({'schema_version': 'yuvin.decision.dataset_written.v1',
               'dataset_id': dataset.dataset_id, 'dataset_digest': dataset.digest,
               'row_count': len(dataset.rows), 'synthetic': True, 'advisory_only': True})
    except DecisionValidationError as exc:
        _error(exc)


@app.command('inspect')
def inspect_case(
    case_file: Path = typer.Option(..., '--case-file'),
    model: Path | None = typer.Option(None, '--model'),
) -> None:
    """Inspect one bounded case without runtime services or provider calls."""
    try:
        case = InvestigationCase.from_mapping(_load_json(
            case_file, maximum=CASE_JSON_MAX_BYTES, size_code='case_too_large'))
        _echo(recommend(case, load_model(model) if model is not None else None).to_dict())
    except DecisionValidationError as exc:
        _error(exc)


@app.command('train')
def train(
    dataset: Path = typer.Option(..., '--dataset'),
    output_model: Path = typer.Option(..., '--output-model'),
    max_depth: str = typer.Option('4', '--max-depth'),
    overwrite: bool = typer.Option(False, '--overwrite'),
) -> None:
    """Train offline with the optional decision extra and export a bounded JSON tree."""
    try:
        try:
            depth = int(max_depth)
        except ValueError:
            raise DecisionValidationError('invalid_integer') from None
        source = load_dataset(dataset)
        model = train_model(source, max_depth=depth)
        write_json_atomic(output_model, model.to_dict(), overwrite=overwrite)
        _echo({'schema_version': 'yuvin.decision.model_written.v1',
               'model_digest': model.model_digest, 'dataset_digest': source.digest,
               'training_count': model.training_count, 'synthetic': source.dataset_id == DEMO_DATASET_ID,
               'advisory_only': True})
    except DecisionValidationError as exc:
        _error(exc)


@app.command('evaluate')
def evaluate(
    dataset: Path = typer.Option(..., '--dataset'),
    model: Path | None = typer.Option(None, '--model'),
    output_report: Path | None = typer.Option(None, '--output-report'),
    overwrite: bool = typer.Option(False, '--overwrite'),
) -> None:
    """Compare measured static preferences on held-out synthetic or local data."""
    try:
        report = evaluate_dataset(load_dataset(dataset), load_model(model) if model is not None else None)
        if output_report is not None:
            write_json_atomic(output_report, report, overwrite=overwrite)
        _echo(report)
    except DecisionValidationError as exc:
        _error(exc)
