# Yuvin Repository Agent Protocol

Yuvin Consequence Governance Runtime is the current product. Historical IGM, Company OS, Agent Factory, console-phase, and research documents are implementation evidence, not the active product definition.

## Start every task

1. Read `README.md`, `PRODUCT.md`, and the relevant document from `docs/README.md`.
2. Read the current task's source and tests.
3. Check `git status --short` and `git log --oneline -10`.
4. Preserve unrelated dirty and untracked files.
5. Check `WORKLOG.md` for an active entry that matches the task.

For historical phase investigation, use the immutable `archive/pre-yuvin-only-extraction` ref. The active `docs/superpowers/` plans and specifications cover only current extraction and remediation work.

## Product invariants

1. Yuvin is the consequence-governance product; `governance` is the sole runtime profile.
2. The governance kernel is the only canonical action-state authority.
3. `VERIFIED` is the only successful action terminal state.
4. Authorization is permission to attempt, not proof of execution or success.
5. Effect-bearing execution requires canonical action ownership, reservation, a prepared connector attempt, and the execution membrane.
6. Source-bound readback is required for `VERIFIED`.
7. Unknown states, stale versions, ambiguous evidence, identity mismatch, or incomplete recovery fail closed.
8. External proposal sources emit bounded candidates only. They cannot authorize, execute, transition, or certify.
9. Historical records are read-only projections. Compatibility cannot become a second writer.
10. State migration is recipient-key sealed-v2 and fresh-target-only. An existing target returns `target_state_root_exists` unchanged; after preserving required evidence, delete and recreate the target as an absent path before a new import. Raw-v1, plaintext fallback, retry, resume, and target reuse are unsupported.

## Engineering discipline

- Use TDD for behavior changes: reproduce red, implement the minimum fix, then run focused and adjacent gates.
- Documentation-only changes require documentation contract and link checks.
- Use one service graph per app; do not create parallel action stores or transition services.
- Keep command identity, tenant, descriptor, expected state, state version, and idempotency binding intact.
- Do not weaken security, readback, reservation, compensation, or release-evidence validators to make tests pass.
- Do not hardcode benchmark outcomes or release counters.
- Do not expose secrets, raw credentials, production tokens, customer payloads, or absolute operator paths in receipts.
- Do not delete historical evidence referenced by a release receipt unless the user explicitly requests that exact evidence removal and accepts the audit impact.

## Worklog and commits

For material work, add an `OPEN` entry to `WORKLOG.md` before editing. Close it with:

- files changed;
- tests and measured results;
- known limitations;
- commit hash when committed.

Commit only files in the current task. Do not stage unrelated user changes.

## Canonical verification entry points

- documentation: `py -3 -m pytest -q tests/test_yuvin_documentation_contract.py`;
- application/settings/container: focused `tests/test_yuvin_*` selectors;
- lifecycle: `tests/test_action_lifecycle.py` and the relevant store/transition tests;
- Phase 8 compatibility: `scripts/run_yuvin_phase8_gates.py`;
- release claims: the phase-specific gate manifest and closeout validator.

`git diff --check` must pass before handoff.

## Historical evidence

`docs/superpowers/`, `WORKLOG.md`, and generated closeout receipts explain how the product reached its current state. Do not use a historical phase plan as a current roadmap unless the user explicitly asks to reopen that phase.
