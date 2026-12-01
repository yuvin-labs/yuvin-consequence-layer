# Decision workbench design

## Intended outcome

Build the deployable near-term architecture selected in the [research dossier](<../../../../research-2026-10-13/decision-system-research-design.md>): a read-only exception workbench, deterministic investigation, optional compact learned selection, offline training, and a reproducible comparison. The user requested the detailed plan and subagent-driven implementation on 13 October 2026. Predictive world models, workflow proof compilers, live-money qualification, and existing audit remediation are separate subsequent projects. This version must work without a model or training dependency and must remain useful when learning does not outperform the runbook.

## Boundary

All new backend behavior lives in `yuvin.decision`, outside the canonical kernel. It may read projections and issue advice; it must never dispatch providers, call action command/transition services, release reservations, approve proposals, create evidence witnesses, or change canonical success. The HTTP workbench is an authenticated GET projection on an existing action. The UI offers inspection and refresh, not automatic execution. The only model choices are bounded investigation steps.

Use the existing Python 3.11+ application, Typer CLI, and React/TypeScript console. Runtime inference uses only the standard library and current dependencies. Training uses an optional `decision` extra with scikit-learn; export a bounded JSON tree, never pickle, arbitrary code, or remote model loading. Existing public API exports, governance profile, connector actions, frozen historical manifests, and authority contracts remain intact.

## Contracts

Implement frozen dataclasses with strict `from_mapping` parsers and JSON-safe `to_dict` methods. Reject unknown fields, booleans where integers are required, non-finite numbers, missing identity, malformed timestamps, future evidence, and unsupported canonical states. UTC timestamps are timezone-aware ISO 8601 strings normalized with `Z`.

`Observation` contains `observation_id`, `kind`, `status`, `source`, `observed_at`, `available_at`, and optional opaque `source_ref`. Kinds are `evidence`, `authority`, `attempt`, `readback`, `descriptor`, and `proof_hold`. Statuses are `present`, `missing`, `unknown`, `stale`, `contradictory`, and `incomplete`. `present` means the named observation exists; it never means successful execution. Identifiers/source references are bounded to 256 characters. No raw provider payload, credential, free-text document, or model-created outcome witness is carried.

`InvestigationCase` contains `case_id`, `tenant_id`, `action_id`, `connector_id`, `action_type`, `canonical_state`, `state_version`, `as_of`, optional `deadline_at`, and a tuple of observations. `state_version` is a positive integer; identifiers are nonempty and bounded. There are at most 64 observations and no duplicate observation IDs. Require `observed_at <= available_at <= as_of`. Deadline may be overdue. Observe the existing canonical lifecycle state names without introducing another state machine authority.

`InvestigationStep` contains `step_id`, `label`, and `reason_code`. The step vocabulary is exactly `inspect_evidence`, `inspect_authority`, `inspect_attempt`, `refresh_readback`, `wait`, `escalate`, and `review_record`. All are advice. `InvestigationDecision` contains the case identity/version/as-of, `strategy`, recommended step, eligible alternatives, reason codes, `unresolved_questions`, `retry_new_effect_blocked`, `model_status`, and `advisory_only=True`. Every decision reports `can_authorize=False`, `can_execute=False`, and `can_verify=False`.

Malformed inputs fail with bounded stable error codes, without reflecting arbitrary payloads or absolute paths. Limits: case JSON 1 MiB; dataset JSON 8 MiB and 10,000 rows; model JSON 512 KiB, 4,095 nodes and depth 16. Validate before traversal or inference.

## Deterministic investigation

`eligible_steps(case)` derives the permitted advice from canonical state and evidence qualifications. `recommend(case, model=None)` applies the runbook or ranks only that eligible set with a validated model.

- Verified or successfully/non-executingly closed cases recommend `review_record`. Failure/compensation states retain investigation/escalation; compensation never becomes success for the original action.
- Proposed/evidence stages inspect evidence and authority. Pending approval inspects authority.
- Authorized/reserved/executing cases inspect the original attempt; readback/settlement cases inspect the attempt and refresh existing readback. These recommendations do not invoke the corresponding canonical commands.
- Incomplete, contradictory, missing, or stale observations remain qualified as such. Absence never becomes a no-effect witness.
- `wait` is eligible only with an explicit future deadline. Overdue cases escalate. Missing deadlines do not authorize indefinite waiting.
- Effect-bearing unresolved states, duplicate blocking, and compensation states set `retry_new_effect_blocked=True`. No model can remove this independently derived condition.

Give every supported state a deterministic recommendation. An optional model can reorder eligible information steps; it cannot add steps, change deadlines, classify outcomes, or weaken the boundary. Invalid/missing model configuration produces the runbook with an explicit model status.

## Compact learning

`case_features(case)` returns a fixed vector based only on canonical state, observation kind/status counts, deadline condition, and evidence ages available at `as_of`. It excludes identities, labels, later adjudication, and hidden content. `FEATURE_NAMES` is versioned and identical for training and inference.

`DecisionDataset` has `schema_version`, `dataset_id`, and rows. Each row has unique `episode_id`, `entity_id`, `split` (`train` or `test`), `case`, `preferred_step`, and `adjudicated_at`. Labels must be eligible for that row. Train/test entities and episode IDs are disjoint. Training cases precede held-out test cases in time. Adjudication can occur after the decision but never appears in features. At least one row exists in each split. Dataset labels are adjudication preferences, not causal returns or production qualification.

`train_model(dataset, max_depth=4, random_state=0)` fits a bounded scikit-learn decision tree on training rows only and exports a JSON `CompactDecisionModel` containing schema/feature versions, known classes, tree nodes, training count, and dataset digest. Inference traverses validated nodes and returns scores for the known step vocabulary. Validate digest, indices, reachability, acyclicity, finite thresholds/distributions, dimensions, and size/depth. A tree score is not a calibrated probability of safe execution.

The optional model is loaded from administrator configuration `YUVIN_DECISION_MODEL_PATH`, resolved in `YuvinAppSettings` as `decision_model_path`. Browser requests cannot choose model files. A configured invalid model falls back to runbook advice and reports a path-free reason. Runtime app import must not import scikit-learn or require it to be installed.

## Evaluation

`evaluate_dataset(dataset, model=None)` compares the deterministic runbook and optional model on every test row with identical inputs and eligibility. Report dataset provenance/digest, train/test counts, matched preferred-step count, mismatch/deferral counts, strategy coverage, and the limitations of static adjudication evaluation. Compute metrics from decisions; never hardcode favourable scores. Entity/time splits and future-evidence validation are mandatory.

Provide `make_demo_dataset()` with deterministic synthetic examples and independent adjudicated step labels. The CLI can write this dataset and train/evaluate it to exercise the pipeline. Label all demo outputs synthetic. A model performing worse than the runbook is an honest result; no real-business improvement claim follows.

## Integration

`case_from_view(view, *, as_of)` converts a canonical read model into an advisory case using exact identity/state/version and bounded internal projection observations. Descriptor presence and proof holds must not be relabelled as external outcome proof. Missing attempt/provider evidence remains unknown. No trusted external readback is fabricated from lifecycle state.

Source-contract clarification during implementation: the current canonical view does not expose a bound connector ID or diagnostic deadline. Use `connector_id="unknown"` and `deadline_at=None` when absent, rather than inferring either from the action name or policy expiry. The integrated decision must explicitly report `connector_identity_unavailable` and an unresolved connector-identity question. Preserve every actual canonical identity/state/version field exactly.

Add `GET /api/v2/action-cases/{action_id}/investigation` to the existing `actions_v2` router. Require a resolved trusted principal even where existing nearby reads allow anonymous projections. Scope query lookup to its tenant. Return `schema_version=yuvin.api.v2.investigation.v1`, generated timestamp, and `data` containing `case`, `decision`, `read_only=True`, and `writer=none`. Respect existing bounded HTTP errors. No caller-supplied observations or tenant override are accepted.

Add Typer `decisions` commands: `demo-dataset --output`, `inspect --case-file [--model]`, `train --dataset --output-model [--max-depth]`, and `evaluate --dataset [--model] [--output-report]`. `python -m yuvin.decision` exposes the same command app. Files are local and bounded; invalid input emits a stable JSON error and nonzero exit. File writes refuse existing targets unless `--overwrite` is explicitly provided, use same-directory atomic publication, and do not modify runtime state. Model training is offline.

## Console experience

Use Impeccable product guidance and existing tokens/components. Add a lazy inline `InvestigationPanel` under action cases, opened by an `Inspect investigation` control. Show recommendation, why it was selected, canonical state/version, evidence qualifications, unresolved questions, retry restriction, model/runbook status, and a refresh control. Distinguish advice from existing governed command controls. No new automatic-effect button is added.

Keep loading, empty, authorization/error, and stale-version states explicit. A response for an old action/version must never replace the current panel. Use cancellation and a request epoch; clear protected content when identity/request scope changes. Preserve keyboard access, labelled controls, reduced-motion behavior, and mobile layout. Extend `getConsole` with an optional `RequestInit` argument to carry an AbortSignal without changing existing callers.

Request scope includes the active operator token and visible tenant. The storage-backed token setter currently emits no same-window notification; a small subscription/change event may be added to that existing helper. Events must contain no credentials. Guard rendering and late completion by the captured scope, and test changing the token while action/version remain constant.

The panel takes `tenantId` as required visible-case context alongside action ID/version. Case and decision tenant must equal that visible tenant. If the token switches before the parent payload refreshes, another tenant's response with equal action/version must show no advice and request a case-list refresh. Missing visible tenant prevents inspection. This display guard never supplies a tenant override to the server.

## Verification and delivery

Run meaningful red/green contract, runbook, model, dataset, evaluation, HTTP integration, CLI, and UI tests. Verify authenticated tenant isolation, no canonical mutation, the accepted-effect/lost-response/incomplete-read counterexample as an advisory case, deadline escalation without false closure, invalid model fallback, temporal leakage rejection, malformed/cyclic model rejection, and stale UI responses.

Build the packaged frontend and refresh current documentation/dependency inventories without changing frozen extraction evidence or validators. Run the retained Python suite, frontend tests/typecheck/build, product boundary, closure/documentation contracts, and installed-package smoke appropriate to the feature. No real provider mutation, live-money activation, public deployment, or customer-performance claim is part of this build.

Existing user edits must be preserved. Review diffs against a captured working-tree baseline instead of attributing pre-existing changes to this feature. The complete working implementation, plan, tests, model/evaluation smoke results, and material limitations form the delivery.
