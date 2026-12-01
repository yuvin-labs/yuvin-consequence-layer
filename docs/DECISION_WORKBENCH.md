# Consequence Layer Decision Workbench

The decision workbench gives read-only investigation advice for an existing
canonical action. It works with a deterministic runbook by default. An optional
compact model can select among eligible investigation steps. Neither strategy
can authorize, execute, verify, release reservations, create witnesses, or
change canonical action state. `VERIFIED` remains the only successful state.

## Inspect an action in the console

Start the configured application with `yuvin serve`, open `/console/action-cases`,
and use **Inspect investigation** on an action. The console needs the normal
trusted operator token; its server-resolved principal scopes the lookup to the
principal's tenant. Identity headers alone do not establish trust. The panel
shows the recommendation, canonical state and version, evidence qualifications,
unresolved questions, retry restriction, and model status. **Refresh investigation**
fetches another GET projection; it does not acquire provider evidence or run a
governed command.

If the visible tenant, action, version, or operator token changes, old advice is
hidden. An identity/version mismatch requires refreshing the action cases before
inspection. Authorization, stale-response, empty, and load failures remain
explicit. The panel has no command button. Existing governed command controls
retain their own authority and version checks.

The current canonical view exposes no bound connector ID or diagnostic deadline.
The projection therefore uses `connector_id="unknown"` and `deadline_at=null`,
with `connector_identity_unavailable` and an unresolved identity question.
Evidence, authority, attempt, and readback observations are internally sourced
and `unknown`; descriptor/proof-hold presence is internal metadata, never
external outcome proof. The workbench does not fetch provider data. An incomplete
or absent read is not a no-effect witness, and an overdue diagnostic deadline
escalates without closing the action.

## Offline demo: dataset, training, evaluation, inspection

Python 3.11 or newer is required. Install the optional training dependency only
where offline training runs. From the repository, the following PowerShell
commands create a fresh local demo directory and exercise the full pipeline:

```powershell
py -3 -m pip install -e ".[decision]"
New-Item -ItemType Directory decision-demo
yuvin decisions demo-dataset --output decision-demo/dataset.json
yuvin decisions train --dataset decision-demo/dataset.json --output-model decision-demo/model.json --max-depth 4
yuvin decisions evaluate --dataset decision-demo/dataset.json --model decision-demo/model.json --output-report decision-demo/evaluation.json
py -3 -c "import json,pathlib; p=pathlib.Path('decision-demo'); d=json.loads((p/'dataset.json').read_text()); (p/'case.json').write_text(json.dumps(d['rows'][-1]['case']), encoding='utf-8')"
yuvin decisions inspect --case-file decision-demo/case.json
yuvin decisions inspect --case-file decision-demo/case.json --model decision-demo/model.json
```

`py -3 -m yuvin.decision` accepts the same subcommands as `yuvin decisions`.
Without the `decision` extra, inspection, evaluation, JSON model inference, and
application startup work without importing scikit-learn. Training then fails
with `decision_training_requires_install_yuvin_decision_extra`.

All CLI writes refuse an existing target unless `--overwrite` is explicitly
provided. The parent directory must exist. Publication is atomic from a
same-directory temporary file. Default no-replace publication requires filesystem
hard-link support; unsupported filesystems fail with `output_write_failed`.
`--overwrite` uses atomic replacement. CLI validation errors are bounded JSON
with `schema_version=yuvin.decision.error.v1`, a stable error code, and a nonzero
exit; they omit file paths and file content. These files do not modify runtime
state.

## Dataset and case schema

A dataset is an object with exactly `schema_version="yuvin.decision.dataset.v1"`,
`dataset_id`, and `rows`. Each row has `episode_id`, `entity_id`, `split` (`train`
or `test`), `case`, `preferred_step`, and `adjudicated_at`. The preferred step
must be eligible for that case. Episode IDs are unique; entities and episodes
are disjoint across splits. Both splits must contain rows, and every training
case precedes every held-out test case. Adjudication may occur later and is
excluded from features.

Each case has `case_id`, `tenant_id`, `action_id`, `connector_id`, `action_type`,
`canonical_state`, positive integer `state_version`, UTC `as_of`, optional
`deadline_at`, and `observations`. Each observation has `observation_id`, `kind`,
`status`, `source`, `observed_at`, `available_at`, and optional opaque
`source_ref`. Timestamps must satisfy `observed_at <= available_at <= as_of`.
Identities and references are nonempty and bounded to 256 characters. Observation
IDs are unique. No raw provider payload, credential, or free-text document is
carried. `present` means an observation exists; it does not establish success.

Kinds are `evidence`, `authority`, `attempt`, `readback`, `descriptor`, and
`proof_hold`. Statuses are `present`, `missing`, `unknown`, `stale`,
`contradictory`, and `incomplete`. Allowed advice steps are exactly
`inspect_evidence`, `inspect_authority`, `inspect_attempt`, `refresh_readback`,
`wait`, `escalate`, and `review_record`. Waiting needs an explicit future
deadline. Unresolved effect-bearing states block advice to retry a new effect;
the model cannot remove that independently derived restriction.

Unknown fields, non-finite values, booleans used as integers, unsupported states,
and future evidence are rejected. Limits are 1 MiB per case JSON, 64 observations
per case, 8 MiB/10,000 rows per dataset, and 512 KiB/4,095 nodes/depth 16 per
model. CLI JSON publication is bounded to 8 MiB. Training defaults to depth 4
and random seed 0. Features are a versioned vector of canonical state,
observation counts/statuses, deadline condition, and available evidence ages;
identities, labels, and later annotations are excluded.

## Optional administrator model

Set `YUVIN_DECISION_MODEL_PATH` to a locally administered JSON model file before
starting the server. `YuvinAppSettings.decision_model_path` resolves this setting;
browser requests cannot select a file or supply observations. A missing setting
uses the runbook (`not_configured`). An invalid configured model falls back to
the runbook (`invalid`) without returning the configured path. A validated
model selects only eligible steps (`used`); unusable eligible scores also fall
back (`no_eligible_scores`). Offline `inspect --model` validates its explicitly
requested file and returns a bounded error if that file is invalid.

Models are finite, bounded JSON trees, never pickle or executable code. Validation
checks schema/feature versions, class vocabulary, dimensions, indices,
reachability, cycles, depth, scores, and digests before traversal. Dataset/model
checksums and declared training metadata describe provenance and consistency;
they are not signatures or authentication, and do not prove a supplied model
never saw test data. Tree scores are not calibrated probabilities of safe
execution. Protect administrator configuration through normal deployment access
controls.

## Reading an evaluation honestly

The report includes dataset/model digests and declared provenance, train/test
counts, matched and mismatched preferred steps, deferrals, model-use coverage,
decision coverage including fallbacks, and measured deltas. Every held-out row
counts, including `wait`/`escalate` deferrals. A worse model result is valid.

The demo has 46 training rows and 23 test rows. It repeats scenario templates
with distinct entities and later test timestamps. Its labels are synthetic
adjudication preferences; this is a reproducible pipeline exercise, not evidence
of causal improvement, novel-scenario generalization, safe provider execution,
customer value, or production qualification. Compare the fresh command output
from your environment rather than relying on a fixed score.

Predictive-state research, workflow compilation, and a customer-backed live
pilot are subsequent projects. This workbench contains no live provider effects
or production-learning claim. See the [API reference](API_REFERENCE.md),
[development guide](DEVELOPMENT.md), [design](superpowers/specs/2026-10-13-decision-workbench-design.md),
and [implementation plan](superpowers/plans/2026-10-13-decision-workbench.md).
