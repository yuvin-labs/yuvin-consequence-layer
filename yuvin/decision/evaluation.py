"""Held-out preference agreement; no causal or customer-benefit claims."""
from __future__ import annotations

from collections import Counter

from .contracts import DecisionValidationError
from .dataset import MAX_DATASET_ROWS, DecisionDataset
from .fixtures import DEMO_DATASET_ID
from .model import CompactDecisionModel
from .runbook import recommend

EVALUATION_SCHEMA_VERSION = "yuvin.decision.evaluation.v1"


def _supplied_model_provenance(model) -> dict | None:
    if model is None:
        return None
    provenance = {"model_digest": None, "declared_training_dataset_digest": None,
                  "declared_training_count": None}
    if not isinstance(model, CompactDecisionModel):
        return provenance
    # Metadata is explicitly a declaration, not proof of an intact artifact or
    # unseen evaluation rows. Keep damaged metadata bounded and path-free while
    # allowing recommendation to retain its normal invalid-model fallback.
    for report_key, model_key in (("model_digest", "model_digest"),
                                  ("declared_training_dataset_digest", "dataset_digest")):
        value = getattr(model, model_key, None)
        if (isinstance(value, str) and len(value) == 64
                and all(character in "0123456789abcdef" for character in value)):
            provenance[report_key] = value
    count = getattr(model, "training_count", None)
    if type(count) is int and 1 <= count <= MAX_DATASET_ROWS:
        provenance["declared_training_count"] = count
    return provenance


def _metrics(rows, model=None, *, model_strategy=False) -> dict:
    matched = deferred = used = evaluated = 0
    statuses = Counter()
    for row in rows:
        decision = recommend(row.case, model)
        evaluated += 1
        selected = decision.recommended_step.step_id
        matched += selected == row.preferred_step
        deferred += selected in {"wait", "escalate"}
        used += decision.strategy == "model"
        statuses[decision.model_status] += 1
    count = len(rows)
    return {
        "evaluated_count": evaluated,
        "matched_count": matched,
        "mismatched_count": count - matched,
        "match_rate": matched / count,
        "deferral_count": deferred,
        "coverage": (used if model_strategy else evaluated) / count,
        "decision_coverage": evaluated / count,
        "fallback_count": count - used if model_strategy else 0,
        "model_status_counts": dict(sorted(statuses.items())),
    }


def evaluate_dataset(dataset: DecisionDataset, model: CompactDecisionModel | None = None) -> dict:
    """Compare on all held-out rows, retaining fallbacks in every denominator.

    ``coverage`` is the fraction using the requested strategy (the optional model
    may fall back); ``decision_coverage`` includes those runbook fallbacks.
    Deferrals are wait/escalate advice and overlap with matches or mismatches.
    ``synthetic`` is the dataset's declared demo identity, not verified provenance.
    ``train_count``/``test_count`` belong to the evaluation dataset. Model training
    metadata is separately attributed under ``supplied_model`` and does not prove
    these evaluation rows were unseen by a model trained on another dataset.
    """
    if not isinstance(dataset, DecisionDataset):
        raise DecisionValidationError("invalid_dataset")
    # Reparse before scoring: even a damaged in-memory dataclass must retain the
    # case, eligibility, entity, and temporal validation required by file inputs.
    dataset = DecisionDataset.from_mapping(dataset.to_dict())
    rows = dataset.test_rows
    strategies = {"runbook": _metrics(rows)}
    comparison = None
    if model is not None:
        strategies["model"] = _metrics(rows, model, model_strategy=True)
        comparison = {
            "matched_count_delta": strategies["model"]["matched_count"] - strategies["runbook"]["matched_count"],
            "match_rate_delta": strategies["model"]["match_rate"] - strategies["runbook"]["match_rate"],
        }
    return {
        "schema_version": EVALUATION_SCHEMA_VERSION,
        "dataset_id": dataset.dataset_id,
        "dataset_digest": dataset.digest,
        "synthetic": dataset.dataset_id == DEMO_DATASET_ID,
        "evaluation_scope": "static_adjudication_preferences",
        "train_count": len(dataset.train_rows),
        "test_count": len(rows),
        "supplied_model": _supplied_model_provenance(model),
        "strategies": strategies,
        "comparison": comparison,
        "limitations": [
            "Labels are static adjudication preferences, not causal returns or verified outcomes.",
            "Agreement does not establish safety, production qualification, or customer benefit.",
            "All test rows count, including wait/escalate deferrals and runbook fallbacks.",
            "Model coverage counts model-used rows; decision coverage includes runbook fallbacks.",
            "Synthetic identifies the declared demo dataset ID; it is not provenance certification.",
            "The synthetic demo repeats scenario templates with distinct entities and later timestamps.",
            "Entity/time holdouts do not establish generalization beyond this dataset.",
            "Train/test counts describe the evaluation dataset, not the supplied model's training rows.",
            "Supplied model training metadata is declared; it does not prove evaluation test rows were unseen.",
        ],
    }
