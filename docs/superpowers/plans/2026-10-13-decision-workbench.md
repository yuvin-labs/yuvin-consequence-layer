# Decision Workbench Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a read-only investigation workbench integrated with Consequence Layer, an optional compact selector, and honest offline training/evaluation.

**Architecture:** Add `yuvin.decision` as advisory logic outside the sole canonical kernel. A deterministic runbook gates all model choices, authenticated read projections serve the console, and bounded JSON tree artifacts support optional inference. Training and synthetic benchmark tools operate offline and never execute provider effects.

**Tech Stack:** Python 3.11+, frozen dataclasses, optional scikit-learn training, existing FastAPI/Typer, React 18 and TypeScript/Vitest/Vite.

**Spec:** `docs/superpowers/specs/2026-10-13-decision-workbench-design.md`.

## Global Constraints

- Python 3.11+; runtime must not require or import scikit-learn during app startup.
- All new backend behavior lives in `yuvin.decision`, outside the canonical kernel.
- Models and workbench cannot authorize, execute, verify, change canonical state, mint witnesses, or release reservations.
- Exact steps: `inspect_evidence`, `inspect_authority`, `inspect_attempt`, `refresh_readback`, `wait`, `escalate`, `review_record`.
- UTC observations satisfy `observed_at <= available_at <= as_of`; at most 64 unique observations; nonempty bounded identities and positive integer versions.
- Case JSON limit 1 MiB; dataset 8 MiB/10,000 rows; model 512 KiB/4,095 nodes/depth 16; reject unknown fields, non-finite values, and bool-as-int.
- Every decision has `advisory_only=True`, `can_authorize=False`, `can_execute=False`, `can_verify=False`.
- An incomplete or absent read is not a no-effect witness; overdue diagnosis escalates without closure.
- Train/test entities and episodes are disjoint and training cases precede held-out test cases; no labels, identities, or later annotations in features.
- GET investigation requires a trusted principal and tenant-scoped lookup; requests cannot choose a model path or supply observations.
- Preserve all existing user edits, frozen historical evidence, sole governance profile, selected connector contracts, and validators.
- This build includes no live provider effects or production-learning claims. Research-world-model and workflow-compiler phases remain subsequent projects.

## Review Focus

1. An accepted refund with a lost response and incomplete read must retain unknown outcome and advice blocking a new conflicting effect (Task 1).
2. Malicious, cyclic, oversized, or non-finite model data must fail boundedly without arbitrary execution (Task 2).
3. Retrospective labels and repeated entities must not leak into test features or benchmark results (Tasks 2 and 3).
4. Anonymous or cross-tenant access must not expose an investigation; reads must not mutate action state (Task 4).
5. A late UI response or error from an old action/version must not display stale protected content (Task 5).

## Task 1: Advisory contracts and deterministic investigation

**Files:** Create `yuvin/decision/__init__.py`, `contracts.py`, `runbook.py`; tests `tests/test_decision_contracts.py`, `tests/test_decision_runbook.py`.

**Interfaces:** Produce `Observation.from_mapping/to_dict`, `InvestigationCase.from_mapping/to_dict`, `InvestigationStep`, `InvestigationDecision.to_dict`, `eligible_steps(case: InvestigationCase) -> tuple[InvestigationStep, ...]`, and `recommend(case: InvestigationCase, model=None) -> InvestigationDecision`. Model duck type is `score_steps(case) -> Mapping[str, float]`; reject/filter scores to eligible steps and apply deterministic fallback on invalid model behavior. Follow spec field definitions verbatim.

- [x] Write red tests for strict timestamps/identity/version parsing, future availability, duplicate observations, unknown fields, and nonfinite/bool integer rejection.
- [x] Write runbook tests with hand-derived recommendations covering every lifecycle state, overdue escalation, wait ineligible without a future deadline, and terminal records.
- [x] Add the counterexample: READBACK_PENDING with incomplete/missing readback remains advisory and `retry_new_effect_blocked is True`; it cannot acquire execute/verify permission or become a no-effect outcome.
- [x] Run `py -3 -m pytest -q tests/test_decision_contracts.py tests/test_decision_runbook.py` and record expected red evidence.
- [x] Implement immutable, bounded contracts and the deterministic eligible set/runbook. Return stable reason codes and meaningful unresolved questions; do not introduce provider/command writers.
- [x] Run focused tests plus `tests/test_action_lifecycle.py tests/test_yuvin_public_api.py`; self-review and report exact changed files/test evidence.

## Task 2: Safe compact model and offline dataset training

**Files:** Create `yuvin/decision/features.py`, `model.py`, `dataset.py`, `training.py`; tests `tests/test_decision_model.py`, `tests/test_decision_training.py`.

**Interfaces:** Consume Task 1 case/step contracts. Produce `FEATURE_NAMES: tuple[str, ...]`, `case_features(case) -> tuple[float, ...]`, `DecisionDataset.from_mapping/to_dict`, `load_dataset(path) -> DecisionDataset`, `CompactDecisionModel.from_mapping/to_dict`, `CompactDecisionModel.score_steps(case) -> Mapping[str,float]`, `load_model(path) -> CompactDecisionModel`, `train_model(dataset, *, max_depth=4, random_state=0) -> CompactDecisionModel`, and `write_json_atomic(path, payload, *, overwrite=False)`. Training imports sklearn inside the training function only. Dataset rows use the exact spec fields; prefer shared validators over duplicate parsing.

- [x] Write red behavioral tests for entity/episode overlap, temporal holdout, ineligible labels, evidence available after the decision, and absence of label/identity features.
- [x] Write red model tests for unknown vocabulary/features, digest mismatch, cycles, unreachable/bad indices, nonfinite thresholds/distributions, and node/depth/byte bounds.
- [x] Run `py -3 -m pytest -q tests/test_decision_model.py tests/test_decision_training.py` for red evidence.
- [x] Implement fixed numeric features, dataset validation, and JSON tree export/inference. Train only on training rows; hash the dataset; include schema/feature versions/counts, but no raw case identities in the model.
- [x] Verify a fitted model round-trips to JSON and selects the same eligible recommendations without importing sklearn for inference. Verify missing sklearn produces a bounded install-the-extra error.
- [x] Implement atomic local JSON publication; existing files require explicit overwrite, temporary files remain under the destination parent, and failed serialization preserves the original.
- [x] Run focused tests plus Task 1 tests; self-review and report red/green evidence and actual model behavior without performance claims.

## Task 3: Honest evaluation and synthetic pipeline fixture

**Files:** Create `yuvin/decision/evaluation.py`, `fixtures.py`; test `tests/test_decision_evaluation.py`.

**Interfaces:** Consume dataset/model/runbook contracts. Produce `evaluate_dataset(dataset: DecisionDataset, model: CompactDecisionModel | None=None) -> dict`, and `make_demo_dataset() -> DecisionDataset`. Reports identify synthetic/adjudication-only scope, computed train/test counts, comparison strategies, matched/mismatched preferred-step counts, deferral counts, coverage, and dataset digest. All test rows count in the denominator.

- [x] Write red tests whose expected metric totals are hand-counted, including a deliberately worse model, deferred cases, and invalid/ineligible model suggestions.
- [x] Verify training rows never contribute to evaluation metrics; future-evidence/overlap violations fail before scoring.
- [x] Run `py -3 -m pytest -q tests/test_decision_evaluation.py` and record red evidence.
- [x] Implement computed metrics and a deterministic synthetic dataset containing independently specified preferences across supported lifecycle/evidence/deadline cases. Vary entities and timestamps with explicit disjoint/time-ordered splits. Do not derive expected labels by calling the production runbook.
- [x] Run focused plus Tasks 1-2 tests; train/evaluate the demo and report actual results, including lack of improvement if present.

## Task 4: Authenticated HTTP projection and offline command line

**Files:** Create `yuvin/decision/integration.py`, `cli.py`, `__main__.py`; modify `yuvin/app_settings.py`, `yuvin/operator/routes/actions_v2.py`, `yuvin/cli.py`, `pyproject.toml`; tests `tests/test_decision_api.py`, `tests/test_decision_cli.py`.

**Interfaces:** Produce `case_from_view(view, *, as_of) -> InvestigationCase`, `investigate_view(view, *, as_of, model_path=None) -> dict`, and a Typer `app` in `yuvin.decision.cli`. Expose the four spec commands through `python -m yuvin.decision` and `yuvin decisions`. Add immutable settings `decision_model_path: Path | None=None`, environment key `YUVIN_DECISION_MODEL_PATH`; resolve it using the existing settings mechanism. Add only `GET /api/v2/action-cases/{action_id}/investigation` to the existing actions_v2 router. Optional extra: `decision = ["scikit-learn>=1.5,<2"]`.

- [x] Write red HTTP tests using real canonical stores/query components: anonymous rejection, tenant isolation, correct identity/version, path-free invalid-model fallback, and unchanged canonical state/version/counts after reads.
- [x] Test conversion does not treat descriptor presence/proof holds/lifecycle projection as fabricated provider or no-effect witnesses.
- [x] Write red CLI tests for demo/train/inspect/evaluate roundtrip, malformed/oversized inputs, existing-output refusal, explicit overwrite, stable JSON errors and nonzero exits.
- [x] Run `py -3 -m pytest -q tests/test_decision_api.py tests/test_decision_cli.py` and record red evidence.
- [x] Implement the read-only bridge and the endpoint with `trusted_principal_from_request(require=True)`, tenant-scoped query, and exact envelope from spec. No new operator route module or kernel writer is introduced.
- [x] Wire settings and optional model fallback; model configuration is administrator-only. Register lazy offline CLI tools and optional training dependency without altering selected connectors or existing public exports.
- [x] Run focused tests plus `tests/test_yuvin_app_settings.py tests/test_yuvin_product_api_v2.py tests/test_yuvin_route_inventory.py tests/test_yuvin_console_route_inventory.py tests/test_yuvin_public_api.py`.

## Task 5: Accessible inline investigation workbench

**Files:** Create `yuvin/operator/ui/src/screens/InvestigationPanel.tsx`, `InvestigationPanel.test.tsx`, `investigation.css`; modify `yuvin/operator/ui/src/screens/ActionCasesSection.tsx` and its test, `yuvin/operator/ui/src/api/client.ts` and its test if needed. Extend existing `src/app/operator.ts` with a bounded token-change subscription/notification if needed, with focused coverage; never put tokens in event payloads or UI output.

**Interfaces:** `InvestigationPanel({actionId, stateVersion, tenantId}: {actionId:string; stateVersion:number; tenantId:string})` fetches the Task 4 endpoint lazily and uses its envelope. The visible tenant is mandatory display context: require case/decision tenant to equal it, not merely each other; missing tenant prevents fetch/display. Token changes with an old case payload must not admit another tenant's advice. `getConsole<T>(path: string, init?: RequestInit)` remains backward compatible. Action cases offer `Inspect investigation` and render the panel inline for the selected action.

- [x] Read Impeccable product register and existing theme/component patterns; reuse the console visual vocabulary.
- [x] Write red UI tests for open/refresh, read-only recommendation/evidence/retry-restriction rendering, authorization errors, missing data, and explicit model fallback status.
- [x] Add deferred-response tests: change action/version while an earlier request is pending; earlier success and earlier failure must both be ignored. Token/tenant request-scope changes must clear protected content and reject old responses even when action/version are unchanged. Aborted requests must not show a spurious error or update unmounted state.
- [x] Run `npm.cmd test -- src/screens/InvestigationPanel.test.tsx` from `yuvin/operator/ui` and record red evidence.
- [x] Implement accessible inline layout with explicit loading/error/stale-version states, request cancellation/epoch, labelled controls, keyboard behavior, mobile wrapping, and existing tokens. Advice must not appear as authorization or automatically submit commands.
- [x] Run the new tests, existing ActionCases/client tests, then `npm.cmd run build`; report build/test output and any changed static assets.

## Task 6: Packaging, documentation, and integrated qualification

**Files:** Create `docs/DECISION_WORKBENCH.md`, `tests/test_decision_packaging.py` as needed; modify `docs/README.md`, `docs/API_REFERENCE.md`, `docs/DEVELOPMENT.md`, current `yuvin/retained_module_closure.v1.json` and `docs/yuvin_document_inventory.v1.json` using their builders. Update exact document registries in `scripts/build_yuvin_document_inventory.py`/`tests/test_yuvin_documentation_contract.py` and the optional-extra expectation in `tests/test_yuvin_release_packaging.py`. If new runtime modules require a bounded current inventory extension, implement that explicitly in `scripts/build_yuvin_dependency_closure.py` with a regression; never modify frozen historical source/deletion manifests or weaken their validation. Package current frontend build outputs and retain captured predecessor immutable assets. Controller owns final WORKLOG and SDD ledger entries. Concurrent root naming reverts may be repaired narrowly in README/PRODUCT/ARCHITECTURE/DIRECTORY_MAP/CHANGELOG and pyproject description while preserving current prose and technical identifiers, as recorded in the ledger.

**Interfaces:** Installed wheel exposes the authenticated endpoint and `yuvin decisions`/`python -m yuvin.decision`; default runtime works without the optional training extra. Documentation gives exact commands, dataset schema, configuration, output limits, synthetic benchmark limitations, and the canonical command boundary.

- [x] Write a behavioral packaging regression for new decision modules/CLI in the built package if existing release tests do not cover them; run it red if a packaging defect exists.
- [x] Document a copyable demo-dataset -> train -> evaluate -> inspect flow and authenticated console investigation. Keep current product identity and production qualification limits.
- [x] Regenerate current document/dependency inventories through existing tooling. Resolve current inventory extensions without weakening frozen extraction verification.
- [x] Run all decision tests and documentation/module/route/release packaging contracts; run the complete retained Python suite once after integration.
- [x] Run all frontend tests/typecheck/build and inspect the rendered workbench with a populated fixture at desktop/mobile widths. Use an isolated local fixture, not a real provider.
- [x] Correct the browser-discovered keyboard refresh defect narrowly in `InvestigationPanel.tsx` and focused/e2e coverage: preserve focus during loading while preventing duplicate refresh requests and retaining scope/cancellation guards. Rebuild assets and inventories after the fix; no wider UI redesign.
- [x] Run `py -3 scripts/check_yuvin_product_boundary.py`, closure `--verify`, documentation inventory validation, `git diff --check`, and an installed-wheel smoke including inference without importing sklearn. Record all actual results and skips.
- [x] Run a fresh CLI demo training/evaluation and report the measured synthetic comparison. Review the complete feature diff against the captured pre-task baseline. Deliver the plan, build, verification evidence, and remaining production/research limitations.

## Execution record

Use `.superpowers/sdd/2026-10-13-decision-workbench/` for plan-owned briefs, reports, baseline copies, review packages, and progress. Preserve prior sibling ledgers. This worktree contains pre-existing edits, so reviewers receive task-scoped diffs against captured working files; do not commit or stage pre-existing contributions. The controller will retain this evidence for the user rather than delete the only uncommitted progress record.

Research phases after this deliverable are separately scoped: predictive-state forecasting with real decision-time trajectories; bounded proof-carrying workflows with validated effect handlers; and a customer-backed constrained live pilot after kernel/deployment qualification. This implementation must not advertise those phases as complete.

## Delivered verification — 2026-10-14

All six task gates and a fresh whole-feature review passed specification and
quality review. Implementation remains local and uncommitted because this
working tree includes prior user changes. Plan-owned snapshots, reports,
reviews, logs, browser images, synthetic artifacts and local wheel/sdist are
retained under `.superpowers/sdd/2026-10-13-decision-workbench/`.

Final retained Python suite: 1,054 passed, 9 existing platform/service skips,
zero deselections. Frontend: 79 tests, TypeScript and build passed; Chromium:
6 tests passed. Installed wheel API/CLI/JSON inference passed with scikit-learn
imports blocked. Product boundary, current closure, strict documentation
inventory, targeted lint and whitespace checks passed. Existing React async
test warnings and tool notices remain disclosed. Readable logs capture the
top-level commands; nested package-build streams are represented by hashes.

The freshly trained 17-node demo tree matched 21/23 synthetic preferences
versus the runbook's 12/23, with 8 versus 5 deferrals. Repeated scenario templates
make this a pipeline exercise, not customer benefit, novel-scenario
generalization or live-provider qualification. The current canonical projection
has no bound connector ID or diagnostic deadline and preserves those unknowns.
Independent production/security/accessibility/platform qualification and the
subsequent research phases remain outside this delivered scope.
