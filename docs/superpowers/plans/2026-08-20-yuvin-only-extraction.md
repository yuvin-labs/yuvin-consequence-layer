# Yuvin-Only Repository Extraction Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Reduce the repository to the canonical Yuvin Consequence Governance Runtime while preserving the governed action lifecycle, selected GitHub and Stripe connectors, the operator console, CLI, MCP proposal boundary, Passport, and a safe canonical-state migration path.

**Architecture:** The migration is serialized because every retained surface currently imports the mixed `core/universal/agent_os`, `dashboard`, and runtime-profile graph. First add import/route/wheel boundary proofs, then make the only runtime profile fail-closed `governance`, extract the computed dependency closure into `yuvin.kernel`, `yuvin.connectors`, and `yuvin.operator`, and finally delete all unreferenced historical systems. No compatibility import, profile, route, direct effector, or hidden optional-runtime path survives the cutover.

**Tech Stack:** Python 3.11+, FastAPI, Pydantic, Typer, SQLite/PostgreSQL, HTTPX, Cryptography/PyNaCl, React 18, Vite, TypeScript, pytest, setuptools.

**Spec:** `docs/superpowers/specs/2026-08-20-yuvin-only-extraction-design.md`

## Global Constraints

- Create `archive/pre-yuvin-only-extraction` and an annotated archive tag before deleting any tracked product source; do not rewrite Git history.
- Preserve the user-owned changes to `evals/yuvin_pilot/reports/github_devops_pilot_proof.json` and `evals/yuvin_pilot/reports/github_devops_pilot_proof.md`; never stage, move, or edit them.
- The only product runtime profile is `governance`. `legacy_full`, `governance_plus_igm`, `company_os`, and `research_lab` must be unavailable, not merely disabled.
- The action kernel is the sole writer: proposal, evidence, approval, authority, reservation, prepared dispatch grant, worker dispatch, independent source readback, settlement, recovery, and compensation remain intact. Only `VERIFIED` is successful completion.
- A legacy, unknown, or ambiguous state root must be read-only until an operator creates a backup/export and invokes an explicit canonical-record migration. No automatic fallback profile is allowed.
- Retain only GitHub issue lifecycle and Stripe refund connector packages. Both retain exact dispatch and source-readback guarantees.
- A final wheel and sdist may contain `yuvin*`, `yuvin_passport*`, necessary packaged console assets, and declared non-package verification tooling only. They must not contain `igm`, `core`, `dashboard`, Company OS, benchmark, evaluation, research, or compatibility namespaces.
- Do not introduce a transition shim such as `core.universal.agent_os -> yuvin.kernel`. Every retained caller must import the new canonical namespace before the former path is deleted.
- Do not turn Passport or connector-pilot evidence into a production-certification claim.
- Every deletion batch is reversible as one commit and is gated by import, route, focused lifecycle, packaging, and clean-install evidence.

## File Structure and Ownership

| Path after migration | Responsibility | Source of truth before migration |
|---|---|---|
| `yuvin/kernel/` | lifecycle, transition service, evidence/authority, reservations, persistence, work/recovery, readback, settlement, compensation | selected closure of `core/universal/agent_os/` and `core/security/` |
| `yuvin/connectors/` | contracts, action-pack runtime, credential lease, hardened transport, workers, GitHub, Stripe | selected closure of `core/universal/agent_os/connector*/` |
| `yuvin/operator/` | FastAPI routes, trusted identity middleware, action/product-control projections, console assets | selected canonical `dashboard/` modules and `dashboard/ui/` |
| `yuvin/service_container.py` | composition of only kernel, connectors, and operator services | current service container without capability/legacy/Company lazy services |
| `yuvin/state_migration.py` | backup manifest, canonical record export validation, explicit import receipt | new product-owned migration boundary |
| `scripts/check_yuvin_product_boundary.py` | AST import, retained-tree, route, and artifact namespace checks | new verification tool |
| `scripts/build_yuvin_release.py` | wheel/sdist/clean-install verification for the reduced package | current release builder, with all old package assumptions removed |
| `tests/test_yuvin_only_*.py` | permanent product-boundary, profile, migration, and packaging regressions | new tests plus retained canonical lifecycle/connector tests |

This is one dependent migration rather than separate parallel plans: profile and route removal must happen before legacy deletion; namespace extraction must precede removal of `core` and `dashboard`; packaging is meaningful only after the tree is reduced.

---

### Task 1: Freeze the recoverable pre-extraction archive and prove the starting boundary

**Files:**
- Create: `docs/YUVIN_EXTRACTION_RELEASE_RECORD.md` (only in the final documentation task; do not create a historical active-source ledger now)
- Modify: `WORKLOG.md`
- Test: Git ref, tag, tree, and dirty-file assertions executed from the isolated extraction worktree

**Interfaces:**
- Consumes: source commit `95b3f53` or the exact extraction-start commit created after the approved plan is committed.
- Produces: immutable branch `archive/pre-yuvin-only-extraction`, annotated tag `yuvin-pre-only-extraction-v1`, and a checked baseline that later tasks use for recovery.

- [ ] **Step 1: Enter the isolated execution worktree and inspect the exact baseline**

Run:

```powershell
git rev-parse HEAD
git status --short
git diff --name-only -- evals/yuvin_pilot/reports/github_devops_pilot_proof.json evals/yuvin_pilot/reports/github_devops_pilot_proof.md
```

Expected: the two pilot reports are still dirty and every planned source path is at one immutable `HEAD` commit.

- [ ] **Step 2: Create the archive branch and annotated tag at that commit**

Run:

```powershell
$start = git rev-parse HEAD
git branch archive/pre-yuvin-only-extraction $start
git tag -a yuvin-pre-only-extraction-v1 $start -m "Pre Yuvin-only extraction archive: $start"
git show-ref --verify refs/heads/archive/pre-yuvin-only-extraction
git show-ref --verify refs/tags/yuvin-pre-only-extraction-v1
```

Expected: both refs point to the same extraction-start commit. Do not use `git reset`, `git rebase`, or force-moving the archive ref.

- [ ] **Step 3: Make the Worklog state exact without recording user-owned report content**

Replace the open entry status with text that names the archive branch, tag, full source commit, and the statement `user-owned pilot proof reports preserved unstaged`. Do not include report payloads or paths other than the two already named in the prior Worklog entry.

- [ ] **Step 4: Verify recovery is possible before any destructive batch**

Run:

```powershell
git ls-tree -r --name-only archive/pre-yuvin-only-extraction -- igm core dashboard | Select-Object -First 20
git diff --name-only archive/pre-yuvin-only-extraction..HEAD -- evals/yuvin_pilot/reports/github_devops_pilot_proof.json evals/yuvin_pilot/reports/github_devops_pilot_proof.md
```

Expected: the archive exposes historical paths and the second command remains empty because dirty files are not committed.

- [ ] **Step 5: Commit only the archive-record Worklog update**

```powershell
git add WORKLOG.md
git commit -m "chore: freeze pre-extraction Yuvin archive"
```

### Task 2: Add permanent product-boundary proof before removing code

**Files:**
- Create: `scripts/check_yuvin_product_boundary.py`
- Create: `tests/test_yuvin_only_boundary.py`
- Modify: `tests/test_yuvin_route_inventory.py`
- Modify: `tests/test_yuvin_release_packaging.py`

**Interfaces:**
- Consumes: a repository root and final product source roots `yuvin`, `yuvin_passport`, and `scripts`.
- Produces: `BoundaryReport` JSON with `forbidden_imports`, `forbidden_paths`, `forbidden_routes`, `forbidden_artifact_paths`, and `failure_count`; exit status is `0` only when all collections are empty.

- [ ] **Step 1: Write the failing product-boundary tests**

Add these assertions to `tests/test_yuvin_only_boundary.py`:

```python
def test_product_boundary_scan_rejects_historical_import_and_tree_names(tmp_path):
    from scripts.check_yuvin_product_boundary import scan_product_boundary

    (tmp_path / "yuvin").mkdir()
    (tmp_path / "yuvin" / "bad.py").write_text("from igm.tools import load_policy\n", encoding="utf-8")
    (tmp_path / "igm").mkdir()

    report = scan_product_boundary(tmp_path, source_roots=("yuvin",))

    assert report["failure_count"] == 2
    assert report["forbidden_imports"] == ["yuvin/bad.py:igm.tools"]
    assert report["forbidden_paths"] == ["igm"]


def test_governance_app_exposes_no_legacy_or_unclassified_route(tmp_path):
    from yuvin.app import create_yuvin_app
    from yuvin.app_settings import YuvinAppSettings

    console = tmp_path / "console"
    console.mkdir()
    (console / "index.html").write_text("<html></html>", encoding="utf-8")
    settings = YuvinAppSettings.resolve(
        {"state_root": str(tmp_path / "state"), "action_db_path": str(tmp_path / "state" / "actions.sqlite3"), "console_asset_root": str(console)},
        environ={},
    )

    rows = create_yuvin_app(settings=settings).state.yuvin_route_inventory["routes"]
    paths = {row["path"] for row in rows}
    assert not any(path.startswith(("/api/chat", "/api/task/", "/api/agent/", "/api/igm-control-room/")) for path in paths)
    assert {row["surface_class"] for row in rows} == {"canonical"}
```

- [ ] **Step 2: Run the tests to confirm they fail against the mixed repository**

Run:

```powershell
pytest tests/test_yuvin_only_boundary.py -q
```

Expected: the import/tree scan identifies `igm`; the governance route assertion fails because compatibility or legacy route descriptors are still present.

- [ ] **Step 3: Implement the deterministic AST and tree scanner**

In `scripts/check_yuvin_product_boundary.py`, define these exact policies and result shape:

```python
FORBIDDEN_IMPORT_PREFIXES = (
    "igm",
    "core.runtime",
    "core.universal.company_memory",
    "core.universal.company_os",
    "core.universal.organs",
    "benchmarks",
    "evals",
)
FORBIDDEN_TOP_LEVEL_PATHS = frozenset({"igm", "core", "dashboard", "benchmarks", "evals", "tools", "extensions"})
FORBIDDEN_ROUTE_PREFIXES = ("/api/chat", "/api/task/", "/api/agent/", "/api/igm-control-room/")


def scan_product_boundary(root: Path, *, source_roots: tuple[str, ...] = ("yuvin", "yuvin_passport")) -> dict[str, object]:
    root = Path(root).resolve()
    forbidden_imports: list[str] = []
    for source_root in source_roots:
        package_root = root / source_root
        if not package_root.is_dir():
            continue
        for path in sorted(package_root.rglob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            modules = []
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    modules.extend(alias.name for alias in node.names)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    modules.append(node.module)
            relative = path.relative_to(root).as_posix()
            forbidden_imports.extend(
                f"{relative}:{module}"
                for module in modules
                if module.startswith(FORBIDDEN_IMPORT_PREFIXES)
            )
    forbidden_paths = sorted(
        path.name for path in root.iterdir() if path.name in FORBIDDEN_TOP_LEVEL_PATHS
    )
    report = {
        "forbidden_imports": sorted(set(forbidden_imports)),
        "forbidden_paths": forbidden_paths,
        "forbidden_routes": [],
        "forbidden_artifact_paths": [],
    }
    report["failure_count"] = sum(len(value) for value in report.values() if isinstance(value, list))
    return report
```

Import `ast` and `Path` in this script. Treat `from core.universal.agent_os` as allowed only until Task 6; after Task 6 add `core.universal.agent_os` to `FORBIDDEN_IMPORT_PREFIXES` and remove `core` from the allowed product tree. Add a `main(argv)` that emits sorted, indented JSON and returns `1` for any failure.

- [ ] **Step 4: Connect existing route and packaging tests to the scanner**

Make `tests/test_yuvin_route_inventory.py` assert `duplicate_route_count == 0`, `unclassified_route_count == 0`, and that every row is canonical. Make `tests/test_yuvin_release_packaging.py` call `scan_product_boundary(ROOT)` after the clean artifact assertion and require a zero failure count.

- [ ] **Step 5: Run the focused boundary gate after the route/profile implementation in Task 3**

Run:

```powershell
pytest tests/test_yuvin_only_boundary.py tests/test_yuvin_route_inventory.py -q
```

Expected: PASS after Task 3; do not commit this task until the route assertion is green.

- [ ] **Step 6: Commit the guardrails**

```powershell
git add scripts/check_yuvin_product_boundary.py tests/test_yuvin_only_boundary.py tests/test_yuvin_route_inventory.py tests/test_yuvin_release_packaging.py
git commit -m "test: guard Yuvin-only product boundary"
```

### Task 3: Make governance the sole bootable profile and remove compatibility route selection

**Files:**
- Modify: `yuvin/installation_profile.py`
- Modify: `yuvin/profile_selection.py`
- Modify: `yuvin/profile_migration.py`
- Modify: `yuvin/installation_store.py`
- Modify: `yuvin/app_settings.py`
- Modify: `yuvin/profiles.py`
- Modify: `yuvin/route_packs.py`
- Modify: `yuvin/app.py`
- Modify: `dashboard/route_mounts.py` (moved to `yuvin/operator/routes.py` in Task 8; make the behavioral reduction now)
- Modify: `yuvin/surface_registry.py`
- Modify: `yuvin/cli.py`
- Modify: `tests/test_yuvin_profile_selection.py`
- Modify: `tests/test_yuvin_profile_cli.py`
- Modify: `tests/test_yuvin_route_inventory.py`
- Delete: `tests/test_yuvin_phase7_profile_matrix.py`, `tests/test_yuvin_phase8_profile_inventory.py`, `tests/test_optional_intelligence_profile_compatibility.py`, and profile/route-equivalence tests that assert legacy behavior

**Interfaces:**
- Consumes: `state_root`, explicit `YUVIN_RUNTIME_PROFILE`, and a persisted installation claim.
- Produces: `ProfileSelectionDecision(effective_profile_id="governance", migration_required=False)` only for new or previously claimed governance roots; raises `YuvinLegacyStateMigrationRequired` for every non-governance or ambiguous root before the app builds services.

- [ ] **Step 1: Write failing single-profile and fail-closed state tests**

Replace legacy expectations in `tests/test_yuvin_profile_selection.py` with:

```python
def test_existing_state_root_requires_explicit_export_before_app_boot(tmp_path):
    from yuvin.app_settings import YuvinAppSettings
    from yuvin.state_migration import YuvinLegacyStateMigrationRequired

    state = tmp_path / "existing"
    state.mkdir()
    (state / "action_state.sqlite3").write_bytes(b"legacy")

    with pytest.raises(YuvinLegacyStateMigrationRequired, match="state_migration_required"):
        YuvinAppSettings.resolve({"state_root": str(state)}, environ={})


def test_legacy_profile_override_is_rejected(tmp_path):
    from yuvin.app_settings import YuvinAppSettings

    with pytest.raises(ValueError, match="unsupported Yuvin profile"):
        YuvinAppSettings.resolve({"state_root": str(tmp_path), "profile_id": "legacy_full"}, environ={})
```

- [ ] **Step 2: Define the product-owned migration-required error**

Create `yuvin/state_migration.py` with this stable exception and receipt types:

```python
class YuvinLegacyStateMigrationRequired(RuntimeError):
    reason_code = "state_migration_required"

    def __init__(self, *, observation_hash: str, classification: str) -> None:
        super().__init__(f"state_migration_required:{classification}:{observation_hash}")
        self.observation_hash = observation_hash
        self.classification = classification
```

Do not expose source paths, database contents, credentials, or raw marker names in the exception message.

- [ ] **Step 3: Reduce selection and settings to `governance` only**

Implement these exact rules:

```python
SOLE_PROFILE_ID = "governance"

def resolve_sole_profile(profile_id: str) -> str:
    selected = str(profile_id or SOLE_PROFILE_ID).strip()
    if selected != SOLE_PROFILE_ID:
        raise ValueError(f"unsupported Yuvin profile: {selected}")
    return SOLE_PROFILE_ID
```

Add `"migration_required"` to `ProfileSelectionSource`, then make `select_installation_profile` claim only `governance`. For existing, ambiguous, unavailable, malformed, or copied roots, return a decision with `selection_source="migration_required"`, `migration_required=True`, and a blank effective profile. `YuvinAppSettings.resolve` must raise `YuvinLegacyStateMigrationRequired` before calling runtime-profile resolution when that decision is returned. Replace `resolve_runtime_profile` in `yuvin/installation_store.py` with `resolve_sole_profile`. Remove `IGM_RUNTIME_PROFILE`, `IGM_DASHBOARD_HOST`, and `IGM_DASHBOARD_PORT` environment fallbacks.

- [ ] **Step 4: Restrict CLI and route packs**

Make `route_pack_ids_for_profile("governance")` return exactly `("canonical_shell", "canonical_core")`; reject every other profile string. Remove the `legacy` Typer group, `profile-migrate` command, and any `profile` output that lists capability packs. `mount_yuvin_routes` must always mount the canonical shell and core routers, with no profile or surface-mode branch.

The final live route inventory must retain only the root-to-console redirect, `/console*`, health/ready, proposal, action, action-case, product-control, selected Stripe webhook, runtime profile readback, and Passport routes. Delete `/legacy`, `/agent`, `/welcome`, `/console-compat*`, `/console-next*`, and `/api/console/legacy` rather than returning a retirement response.

- [ ] **Step 5: Collapse the surface registry to canonical descriptors**

Delete compatibility, optional, research, and archived descriptors from `default_product_surface_registry`. Keep route inventory validation strict: every mounted route must resolve to one canonical descriptor and no duplicate `(method, path)` pair is permitted.

- [ ] **Step 6: Run the profile and route gates**

Run:

```powershell
pytest tests/test_yuvin_profile_selection.py tests/test_yuvin_profile_cli.py tests/test_yuvin_route_inventory.py tests/test_yuvin_only_boundary.py -q
```

Expected: new roots boot as governance, legacy roots fail closed before service construction, and all mounted routes are canonical.

- [ ] **Step 7: Commit the sole-profile cutover**

```powershell
git add yuvin/installation_profile.py yuvin/profile_selection.py yuvin/profile_migration.py yuvin/state_migration.py yuvin/app_settings.py yuvin/profiles.py yuvin/route_packs.py yuvin/app.py yuvin/cli.py yuvin/surface_registry.py dashboard/route_mounts.py tests
git rm -- tests/test_yuvin_phase7_profile_matrix.py tests/test_yuvin_phase8_profile_inventory.py tests/test_optional_intelligence_profile_compatibility.py
git commit -m "feat: make governance the only Yuvin runtime profile"
```

### Task 4: Remove mixed-runtime composition dependencies before computing the retained closure

**Files:**
- Modify: `yuvin/service_container.py`
- Modify: `yuvin/runtime.py`
- Modify: `yuvin/actions.py`
- Modify: `yuvin/connectors.py`
- Modify: `yuvin/cli.py`
- Modify: `yuvin/production_doctor.py`
- Create: `tests/test_yuvin_only_composition.py`
- Modify: `tests/test_yuvin_service_container.py`, `tests/test_yuvin_connectors_cli.py`, `tests/test_yuvin_runtime.py`

**Interfaces:**
- Consumes: the Task 3 sole-profile settings and canonical Agent OS services that will be moved in Tasks 6 and 7.
- Produces: composition that references no `core.runtime`, IGM, Company OS, capability pack, direct agent/task API, or non-selected connector implementation.

- [ ] **Step 1: Write failing composition assertions**

```python
def test_yuvin_composition_has_no_mixed_runtime_dependencies():
    sources = [
        ROOT / "yuvin" / "service_container.py",
        ROOT / "yuvin" / "runtime.py",
        ROOT / "yuvin" / "actions.py",
        ROOT / "yuvin" / "connectors.py",
        ROOT / "yuvin" / "cli.py",
        ROOT / "yuvin" / "production_doctor.py",
    ]
    forbidden = ("core.runtime", "igm", "company_os", "company_memory", "capability_pack", "legacy_action")

    assert all(not any(token in source.read_text(encoding="utf-8") for token in forbidden) for source in sources)


def test_public_connector_broker_exposes_selected_provider_types_only():
    from yuvin.connectors import supported_connector_ids

    assert supported_connector_ids() == ("github", "stripe")
```

- [ ] **Step 2: Delete runtime-profile and capability-pack composition**

Remove `CapabilityPackRuntime`, `load_profile_capability_runtime`, `RuntimeProfile`, `profile_pack_ids`, capability provider factories, `legacy_runtime_factory`, lazy legacy runtime, Company OS lazy service, and `_build_legacy_chat_executor` from `YuvinServiceContainer`. Replace them with a `governance_profile_id: Literal["governance"]` diagnostic and canonical-only service construction. Remove `core.runtime` imports from the listed files; `YuvinRuntime` becomes a container-backed proposal/status facade and deletes `run_task` and direct `execute_agent_os_action` delegation.

- [ ] **Step 3: Restrict public connectors before moving their implementation**

Remove Cloud IAM and Jira imports and exports from `yuvin/connectors.py`. Add this public helper and use it in CLI/catalog validation:

```python
SUPPORTED_CONNECTOR_IDS = ("github", "stripe")


def supported_connector_ids() -> tuple[str, str]:
    return SUPPORTED_CONNECTOR_IDS
```

Every unsupported connector ID must raise `ValueError(f"unsupported Yuvin connector: {connector_id}")`; do not retain fallback adapters.

- [ ] **Step 4: Reduce CLI and action exports to canonical operations**

Remove daemon start/stop helpers, `igm` command aliases, legacy action readers/status migration inventory, legacy CLI groups, and direct runtime execution verbs. Keep action reads/commands, proposal submission, selected connector administration, state backup/import, profile status, and Passport commands. Remove public imports of `legacy_action_read_index`, `legacy_action_reader`, `legacy_action_status`, and any `legacy_*` Yuvin API.

- [ ] **Step 5: Run the pre-closure composition gate**

Run:

```powershell
rg -n "core\.runtime|from igm|import igm|company_os|company_memory|capability_pack|legacy_action" yuvin/service_container.py yuvin/runtime.py yuvin/actions.py yuvin/connectors.py yuvin/cli.py yuvin/production_doctor.py yuvin_passport scripts
pytest tests/test_yuvin_only_composition.py tests/test_yuvin_service_container.py tests/test_yuvin_connectors_cli.py tests/test_yuvin_runtime.py -q
```

Expected: the search has no active product matches and all focused tests pass.

- [ ] **Step 6: Commit the pre-closure composition reduction**

```powershell
git add yuvin tests/test_yuvin_only_composition.py tests/test_yuvin_service_container.py tests/test_yuvin_connectors_cli.py tests/test_yuvin_runtime.py
git commit -m "refactor: remove mixed runtime dependencies from Yuvin composition"
```

### Task 5: Build and freeze the exact retained Python dependency closure

**Files:**
- Create: `scripts/build_yuvin_dependency_closure.py`
- Create: `yuvin/retained_module_closure.v1.json`
- Create: `tests/test_yuvin_module_closure.py`
- Modify: `scripts/check_yuvin_product_boundary.py`

**Interfaces:**
- Consumes: explicit entry modules and package-data roots listed below.
- Produces: a sorted, source-relative manifest with `kernel_modules`, `connector_modules`, `operator_modules`, `package_data`, `external_dependencies`, and `unresolved_local_imports`.

- [ ] **Step 1: Write the failing closure test**

```python
def test_retained_module_closure_is_complete_and_has_no_historical_dependency():
    from scripts.build_yuvin_dependency_closure import build_closure

    report = build_closure(Path(__file__).resolve().parents[1])

    assert report["unresolved_local_imports"] == []
    assert report["historical_dependencies"] == []
    assert "core/universal/agent_os/action_lifecycle.py" in report["kernel_modules"]
    assert "core/universal/agent_os/connector/github/runtime_binding.py" in report["connector_modules"]
```

- [ ] **Step 2: Implement AST closure construction without importing runtime code**

Use `ast.parse` and module-path resolution for Python files. Start traversal from this immutable root list:

```python
ENTRY_MODULES = (
    "yuvin.app",
    "yuvin.app_settings",
    "yuvin.service_container",
    "yuvin.actions",
    "yuvin.cli",
    "yuvin.connectors",
    "yuvin.consequence_passport_operator",
    "yuvin.mcp_server",
    "yuvin.passport_api",
    "dashboard.action_service",
    "dashboard.console_command_descriptors",
    "dashboard.product_control_command_descriptors",
    "dashboard.routes.actions_v1",
    "dashboard.routes.actions_v2",
    "dashboard.routes.consequence_passports_v2",
    "dashboard.routes.health",
    "dashboard.routes.productization_v2",
    "dashboard.routes.proposals_v1",
    "dashboard.routes.runtime_profile",
    "dashboard.routes.stripe_webhooks_v2",
)
```

Classify `core/universal/agent_os/connector/github/**` and `core/universal/agent_os/connector/stripe/**` as connector modules. Classify their non-connector Agent OS dependencies and selected `core/security/**` dependencies as kernel modules. Classify retained `dashboard/**` entries as operator modules. Add YAML, JSON schema, console assets, and the selected connector package files referenced by relative file reads to `package_data`.

If traversal reaches `igm`, `core/runtime`, `core/universal/company_*`, `core/universal/organs`, `benchmarks`, `evals`, or a local module outside the explicit entry graph, emit a `historical_dependencies` row containing importer and imported module. Do not silently skip it.

- [ ] **Step 3: Generate the checked-in manifest and review it before moving files**

Run:

```powershell
python scripts/build_yuvin_dependency_closure.py --write yuvin/retained_module_closure.v1.json
python scripts/build_yuvin_dependency_closure.py --verify yuvin/retained_module_closure.v1.json
```

Expected: zero unresolved and historical dependencies. If the report identifies one, remove the dependence from the retained source first; do not add a historical namespace to an allowlist.

- [ ] **Step 4: Run and commit the closure proof**

```powershell
pytest tests/test_yuvin_module_closure.py -q
git add scripts/build_yuvin_dependency_closure.py yuvin/retained_module_closure.v1.json tests/test_yuvin_module_closure.py scripts/check_yuvin_product_boundary.py
git commit -m "test: freeze retained Yuvin dependency closure"
```

### Task 6: Extract the canonical action kernel without a compatibility shim

**Files:**
- Create: `yuvin/kernel/__init__.py`
- Create: `yuvin/kernel/` files corresponding exactly to `kernel_modules` in `yuvin/retained_module_closure.v1.json`
- Modify: all retained imports in `yuvin/`, retained operator modules, retained connector modules, and canonical tests
- Modify: `yuvin/actions.py`, `yuvin/runtime.py`, `yuvin/mcp_server.py`, `yuvin/service_container.py`
- Delete: the matching source files under `core/universal/agent_os/` and `core/security/` after all imports are migrated
- Test: `tests/test_canonical_action_flow.py`, `tests/test_action_closure_runtime.py`, `tests/test_action_closure_worker_runtime.py`, `tests/test_yuvin_service_container.py`

**Interfaces:**
- Consumes: `kernel_modules` and `package_data` from the frozen closure manifest.
- Produces: public imports rooted at `yuvin.kernel`; no retained source imports `core.universal.agent_os` or `core.security`.

- [ ] **Step 1: Write the failing namespace-isolation test**

```python
def test_retained_product_sources_import_kernel_only():
    from scripts.check_yuvin_product_boundary import scan_product_boundary

    report = scan_product_boundary(Path(__file__).resolve().parents[1])

    assert report["forbidden_imports"] == []
    assert not (Path(__file__).resolve().parents[1] / "core" / "universal" / "agent_os").exists()
```

Keep the second assertion marked `pytest.mark.xfail(strict=True)` until the final core removal task; unmark it only when the move and deletion are complete.

- [ ] **Step 2: Move files according to the reviewed manifest, preserving package-relative layout**

For each `kernel_modules` entry, use `git mv` from `core/universal/agent_os/<relative>.py` to `yuvin/kernel/<relative>.py`, and from any selected `core/security/<relative>.py` to `yuvin/kernel/security/<relative>.py`. Create `__init__.py` files for every new package directory. Do not copy files and do not leave an old import facade.

- [ ] **Step 3: Rewrite imports mechanically and review every changed import**

Apply these direct substitutions only in paths retained by the closure manifest:

```text
from core.universal.agent_os.   -> from yuvin.kernel.
import core.universal.agent_os. -> import yuvin.kernel.
from core.security.             -> from yuvin.kernel.security.
import core.security.           -> import yuvin.kernel.security.
```

Then run `rg -n "core\.universal\.agent_os|core\.security" yuvin tests scripts` and resolve every remaining occurrence by either a new Yuvin import or deletion of the historical caller. A bare `try/except ImportError` is not an acceptable resolution.

- [ ] **Step 4: Preserve the kernel invariants with focused tests**

Run:

```powershell
pytest tests/test_canonical_action_flow.py tests/test_action_closure_runtime.py tests/test_action_closure_worker_runtime.py tests/test_yuvin_service_container.py -q
```

Expected: proposal admission, approval/authority closure, reservation, prepared dispatch, source readback, `VERIFIED`, recovery, settlement, and compensation behavior are unchanged.

- [ ] **Step 5: Verify the manifest and commit the kernel move**

Run:

```powershell
python scripts/build_yuvin_dependency_closure.py --verify yuvin/retained_module_closure.v1.json
git diff --check
```

Commit only the moved kernel files, import rewrites, and focused tests:

```powershell
git add yuvin/kernel yuvin/actions.py yuvin/runtime.py yuvin/mcp_server.py yuvin/service_container.py yuvin tests scripts
git commit -m "refactor: extract canonical Yuvin kernel"
```

The `git mv` operations in Step 2 stage each old kernel path as a deletion; confirm that with `git diff --cached --name-status | Select-String '^(R|D)'` before committing.

### Task 7: Extract only the selected connector platform

**Files:**
- Move: `yuvin/connectors.py` to `yuvin/connectors/__init__.py`
- Create: `yuvin/connectors/github/` from the manifest-selected GitHub package
- Create: `yuvin/connectors/stripe/` from the manifest-selected Stripe package
- Create: `yuvin/connectors/schemas/` from selected connector schemas
- Modify: `yuvin/connectors/__init__.py`, `yuvin/service_container.py`, `yuvin/cli.py`, selected operator routes, and connector tests
- Delete: Cloud IAM, Jira, generic legacy connector adapters, and their package data after imports are removed
- Test: `tests/test_yuvin_action_pack_starters.py`, `tests/test_yuvin_github_action_pack_runtime.py`, `tests/test_yuvin_action_pack_qualification_runner.py`, `tests/test_github_real_connector.py`, selected Stripe tests

**Interfaces:**
- Consumes: kernel interfaces for action contracts, reservation, dispatch grants, and source-readback decisions.
- Produces: `yuvin.connectors.github` and `yuvin.connectors.stripe` with no other provider module exported or packaged.

- [ ] **Step 1: Write failing selected-provider-only tests**

```python
def test_public_connector_catalog_is_exactly_github_and_stripe():
    from yuvin.connectors import supported_connector_ids

    assert supported_connector_ids() == ("github", "stripe")


def test_connector_package_tree_contains_no_cloud_iam_or_jira():
    root = Path(__file__).resolve().parents[1] / "yuvin" / "connectors"
    assert not (root / "cloud_iam").exists()
    assert not (root / "jira").exists()
```

- [ ] **Step 2: Convert the broker module into the selected connector package and move data**

Run `git mv yuvin/connectors.py yuvin/connectors/__init__.py`, then use the manifest to move connector source and package data, including GitHub and Stripe definitions, connector package JSON, and selected JSON schemas. The moved `__init__.py` continues to export only GitHub/Stripe adapter, contract, credential lease, transport, worker, qualification, and webhook types that its callers actually use. Delete `CloudIamRoleBindingAdapterV1`, `JiraIssueTransitionAdapterV1`, their definitions, and every `__all__` entry that exposes them.

- [ ] **Step 3: Preserve connector authority and source verification**

Keep these existing functions/classes in the extracted namespace and update their imports instead of replacing them: `DispatchCapabilityAuthority`, `PreparedDispatchGrantV1`, `CanonicalWorkerExecutorBridge`, `HardenedConnectorTransport`, GitHub and Stripe `runtime_binding`, and Stripe webhook ingress. The extracted worker must continue to reject a dispatch without a prepared grant and must require independent source readback before `VERIFIED`.

- [ ] **Step 4: Run selected connector proof**

Run:

```powershell
pytest tests/test_yuvin_action_pack_starters.py tests/test_yuvin_github_action_pack_runtime.py tests/test_yuvin_action_pack_qualification_runner.py tests/test_github_real_connector.py tests/test_stripe_webhook_ingress_v2.py -q
```

Expected: GitHub and Stripe run through canonical dispatch/readback; Cloud IAM and Jira are neither importable nor included in the catalog.

- [ ] **Step 5: Commit the selected connector extraction**

```powershell
git add yuvin/connectors yuvin/service_container.py yuvin/cli.py yuvin tests
git rm -r -- core/universal/agent_os/connector/cloud_iam core/universal/agent_os/connector/jira
git commit -m "refactor: retain only Yuvin GitHub and Stripe connectors"
```

### Task 8: Move the canonical operator surface and console out of `dashboard`

**Files:**
- Create: `yuvin/operator/__init__.py`
- Create: `yuvin/operator/action_service.py` by moving the retained canonical portion of `dashboard/action_service.py`
- Create: `yuvin/operator/services.py`
- Create: `yuvin/operator/routes.py`
- Create: `yuvin/operator/routes/` from retained `actions_v1`, `actions_v2`, `consequence_passports_v2`, `health`, `productization_v2`, `proposals_v1`, `runtime_profile`, and `stripe_webhooks_v2`
- Create: `yuvin/operator/static/console/` and move the built assets from `dashboard/static/console/`
- Create: `yuvin/operator/ui/` and move the React/Vite source from `dashboard/ui/`
- Modify: `yuvin/app.py`, `yuvin/service_container.py`, `scripts/build_yuvin_release.py`, operator and frontend tests
- Delete: `dashboard/` modules not named in the retained closure and every legacy shell/chat/task/control-room route

**Interfaces:**
- Consumes: a `YuvinOperatorServices` object created by the service container, plus FastAPI `app.state` for request-scoped identity and product projections.
- Produces: canonical `/console`, `/api/v1/action-proposals*`, `/api/v1/actions*`, `/api/v2/action-cases*`, `/api/v2/intervention-cases*`, `/api/v2/consequence-passports*`, product-control, health/ready, profile readback, and selected Stripe webhook routes.

- [ ] **Step 1: Write the failing operator import and route assertions**

```python
def test_yuvin_app_uses_operator_namespace_not_dashboard():
    source = (ROOT / "yuvin" / "app.py").read_text(encoding="utf-8")
    assert "dashboard." not in source
    assert "yuvin.operator" in source


def test_console_has_no_migration_or_legacy_aliases(client):
    for path in ("/console-compat", "/console-next", "/api/console/legacy", "/api/chat"):
        assert client.get(path).status_code == 404
```

- [ ] **Step 2: Define the operator service boundary**

Rename the retained `DashboardActionServices` dataclass to `YuvinActionServices` in `yuvin/operator/action_service.py`. In `yuvin/operator/services.py`, use an immutable dataclass that carries only canonical collaborators:

```python
@dataclass(frozen=True)
class YuvinOperatorServices:
    action_services: YuvinActionServices
    proposal_intake_service: CanonicalProposalIntakeService
    canonical_action_flow_service: CanonicalActionFlowService
    product_control_plane: YuvinProductControlPlaneService
    consequence_passport_service: ConsequencePassportOperatorService
    principal_provider: Callable[[Request], TrustedActionPrincipal]
```

Do not include `legacy_runtime`, capability packs, Company OS, chat executors, task solvers, console proof execution, or a generic runtime object.

- [ ] **Step 3: Move retained route code and rewrite imports**

Move the retained routers and their direct helpers into `yuvin/operator/routes/`. Replace `dashboard.context` contextvars with `request.app.state.yuvin_operator_services`; install the trusted principal and admin-mutation middleware from `yuvin.operator.middleware`. `yuvin.app.create_yuvin_app` must import and invoke only `yuvin.operator.routes.mount_operator_routes`.

- [ ] **Step 4: Move and simplify the React console**

Move `dashboard/ui/` to `yuvin/operator/ui/` and update Vite output to `yuvin/operator/static/console`. Remove the console-migration panel and all `/console-compat`/`/console-next` language from `ConsoleNext.tsx`, its tests, `ProductShell.tsx`, and route configuration. Preserve action cases, connectors, Passport, audit, readiness, and error-state UI; no component may call a chat, task, agent, Company OS, or legacy console endpoint.

- [ ] **Step 5: Run backend and frontend operator gates**

Run:

```powershell
pytest tests/test_yuvin_console_route_inventory.py tests/test_yuvin_route_inventory.py tests/test_yuvin_product_api_v2.py -q
Push-Location yuvin/operator/ui
npm test
npm run build
Pop-Location
```

Expected: all live backend routes are canonical, the console build is emitted under `yuvin/operator/static/console`, and browser code makes only retained action/product-control/connector/Passport calls.

- [ ] **Step 6: Commit the operator migration**

```powershell
git add yuvin/operator yuvin/app.py yuvin/service_container.py scripts tests
git rm -r -- dashboard
git commit -m "refactor: move canonical operator surface into Yuvin"
```

### Task 9: Delete obsolete public facades after composition and namespace cutover

**Files:**
- Modify: `yuvin/service_container.py`
- Modify: `yuvin/cli.py`
- Modify: `yuvin/actions.py`
- Modify: `yuvin/runtime.py`
- Modify: `yuvin/connectors.py`
- Modify: `yuvin/mcp_server.py`
- Delete: `yuvin/compatibility_replacements.py`, `yuvin/legacy_operator.py`, `yuvin/legacy_paths.py`, `yuvin/legacy_path_inventory.py`, `yuvin/legacy_path_observations.py`, `yuvin/legacy_path_static_audit.py`, `yuvin/deprecation.py`, and related compatibility tests
- Test: `tests/test_yuvin_service_container.py`, `tests/test_yuvin_connectors_cli.py`, `tests/test_yuvin_mcp_server.py`, `tests/test_yuvin_runtime.py`

**Interfaces:**
- Consumes: extracted kernel, connectors, and operator services from Tasks 6-8.
- Produces: no importable legacy Yuvin facade and no user-facing command, endpoint, or module that can enumerate or invoke historical behavior.

- [ ] **Step 1: Write failing absence and MCP-boundary tests**

```python
def test_historical_yuvin_facades_are_not_importable():
    import importlib.util

    for name in (
        "yuvin.compatibility_replacements",
        "yuvin.legacy_operator",
        "yuvin.legacy_paths",
        "yuvin.legacy_path_inventory",
        "yuvin.legacy_path_observations",
        "yuvin.legacy_path_static_audit",
        "yuvin.deprecation",
    ):
        assert importlib.util.find_spec(name) is None


def test_mcp_exposes_proposal_and_read_tools_only():
    from yuvin.mcp_server import YuvinMCPServer

    assert {tool["name"] for tool in YuvinMCPServer.tools()} == {
        "yuvin_list_actions", "yuvin_propose_action", "yuvin_get_action_status", "yuvin_get_consequence_passport_status"
    }
```

- [ ] **Step 2: Remove every caller before deleting the facades**

Run `rg -n "compatibility_replacements|legacy_operator|legacy_paths|legacy_path_inventory|legacy_path_observations|legacy_path_static_audit|yuvin\.deprecation" yuvin yuvin_passport scripts tests`. Replace no occurrence with a compatibility wrapper: retained callers use canonical action/profile/state-migration interfaces; historical callers are deleted with their tests.

- [ ] **Step 3: Delete facades and prove direct-effect paths are absent**

```powershell
git rm -- yuvin/compatibility_replacements.py yuvin/legacy_operator.py yuvin/legacy_paths.py yuvin/legacy_path_inventory.py yuvin/legacy_path_observations.py yuvin/legacy_path_static_audit.py yuvin/deprecation.py
rg -n "legacy_runtime|company_os|capability_runtime|IGMRuntime|run_agent_os_task|execute_agent_os_action|legacy_action" yuvin yuvin_passport scripts tests
```

Expected: the second command produces no active product reference.

- [ ] **Step 4: Run facade, container, CLI, runtime, and MCP gates**

```powershell
pytest tests/test_yuvin_only_composition.py tests/test_yuvin_service_container.py tests/test_yuvin_connectors_cli.py tests/test_yuvin_mcp_server.py tests/test_yuvin_runtime.py -q
```

Expected: tests prove the container has no historical slot and MCP cannot approve or execute.

- [ ] **Step 5: Commit the facade deletion**

```powershell
git add yuvin yuvin_passport tests
git commit -m "refactor: delete obsolete Yuvin compatibility facades"
```

### Task 10: Implement explicit backup/export and canonical-record migration

**Files:**
- Modify: `yuvin/state_migration.py`
- Modify: `yuvin/profile_migration.py`
- Modify: `yuvin/cli.py`
- Create: `tests/test_yuvin_state_migration.py`
- Modify: `tests/test_yuvin_profile_selection.py`

**Interfaces:**
- Consumes: a source state root, an operator-provided export directory, an expected observation hash, and an explicit command ID.
- Produces: `YuvinStateBackupReceiptV1` and `YuvinCanonicalStateMigrationReceiptV1`; the source root is never opened writable and only verified v2 canonical action records are copied into a new target state root.

- [ ] **Step 1: Write failing backup and migration tests**

```python
def test_backup_is_read_only_and_hashes_every_exported_file(tmp_path):
    from yuvin.state_migration import export_legacy_state_root

    source = tmp_path / "source"
    source.mkdir()
    (source / "action_state.sqlite3").write_bytes(b"fixture")
    before = (source / "action_state.sqlite3").read_bytes()

    receipt = export_legacy_state_root(source, export_root=tmp_path / "exports", command_id="backup-1")

    assert receipt["source_mutation_count"] == 0
    assert receipt["file_hashes"]
    assert (source / "action_state.sqlite3").read_bytes() == before


def test_migration_rejects_noncanonical_record_and_preserves_valid_verified_record(tmp_path):
    from yuvin.state_migration import import_canonical_state_export

    export = _make_export_with_one_verified_v2_record_and_one_unknown_record(tmp_path)
    receipt = import_canonical_state_export(export, target_state_root=tmp_path / "target", command_id="import-1")

    assert receipt["imported_action_count"] == 1
    assert receipt["rejected_record_count"] == 1
    assert receipt["source_mutation_count"] == 0
```

- [ ] **Step 2: Implement a copy-only export receipt**

`export_legacy_state_root` must enumerate only regular files directly or recursively below the supplied root without following symlinks. For every file, copy it to a newly created command-ID directory beneath `export_root`, calculate SHA-256 before and after copy, and fail if hashes differ. Write a JSON manifest containing schema version, observation hash, relative paths, hashes, byte counts, command ID, UTC timestamp, and `source_mutation_count: 0`. Reject existing non-empty export destinations and reject any source entry that is a symlink/reparse point.

- [ ] **Step 3: Implement a strict canonical-record importer**

Open the exported SQLite database via a read-only URI. Read only `action_records_v2`, `action_creation_commands_v2`, and `action_transitions_v2`; require a valid tenant ID, valid `ActionState`, positive state version, parseable identity JSON, and a complete event/receipt chain. Import only records whose transition chain is valid under `ALLOWED_ACTION_TRANSITIONS_V2` and whose terminal state is one of the canonical states. Unknown tables, rows, JSON fields, or invalid transition evidence are added to the sorted rejected-record digest and never copied. Create a fresh target state root and bootstrap its governance installation claim only after the import receipt is durably written.

- [ ] **Step 4: Add explicit CLI commands and remove profile mutation**

Expose exactly these commands:

```text
yuvin state export --state-root <path> --export-root <path> --command-id <id>
yuvin state import --export-manifest <path> --target-state-root <path> --command-id <id>
```

Both commands print secret-free receipts, require explicit paths and command IDs, and exit non-zero on any rejected validation needed for a full import. Do not retain `profile-migrate`; an operator creates a backup first and imports a new canonical installation instead.

- [ ] **Step 5: Run migration gates and commit**

Run:

```powershell
pytest tests/test_yuvin_state_migration.py tests/test_yuvin_profile_selection.py tests/test_yuvin_profile_cli.py -q
git add yuvin/state_migration.py yuvin/profile_migration.py yuvin/cli.py tests/test_yuvin_state_migration.py tests/test_yuvin_profile_selection.py tests/test_yuvin_profile_cli.py
git commit -m "feat: add explicit canonical Yuvin state migration"
```

### Task 11: Delete the historical source tree in verified dependency order

**Files:**
- Delete: `igm/`
- Delete: remaining `core/` after Tasks 5 and 6
- Delete: remaining `dashboard/` after Task 8
- Delete: `benchmarks/`, `evals/`, `tools/`, `validation/`, `abduction/`, `embodiment/`, `extensions/`, `igm_data/`, and historical research/topology/simulation/learning trees
- Delete: obsolete root IGM plans, historical `docs/superpowers/` evidence, legacy Worklog entries, and documentation inventory records that describe deleted files
- Retain: `yuvin/`, `yuvin_passport/`, selected `scripts/` verification tools, canonical tests, package metadata, product documentation, and `docs/YUVIN_EXTRACTION_RELEASE_RECORD.md`
- Modify: `scripts/check_yuvin_product_boundary.py`, `tests/test_yuvin_only_boundary.py`

**Interfaces:**
- Consumes: zero-error closure manifest, zero-error boundary scanner, and the archive ref from Task 1.
- Produces: a physical source tree with no historical namespace, rather than an inactive historical directory.

- [ ] **Step 1: Write a failing final-tree allowlist test**

```python
ALLOWED_TOP_LEVEL = frozenset({
    ".gitignore", "AGENTS.md", "ARCHITECTURE.md", "CHANGELOG.md", "DIRECTORY_MAP.md", "LICENSE",
    "PRODUCT.md", "README.md", "pyproject.toml", "scripts", "tests", "docs", "yuvin", "yuvin_passport",
})


def test_repository_has_only_yuvin_product_top_level_paths():
    actual = {path.name for path in ROOT.iterdir() if path.name != ".git"}
    assert actual <= ALLOWED_TOP_LEVEL
```

Keep `.github/` only if it contains solely the final product test/release workflow; otherwise delete it and remove it from the allowlist.

- [ ] **Step 2: Produce and review the exact deletion manifest before executing it**

Run the closure verifier and enumerate candidates from the archive diff:

```powershell
python scripts/build_yuvin_dependency_closure.py --verify yuvin/retained_module_closure.v1.json
git diff --name-status archive/pre-yuvin-only-extraction..HEAD -- yuvin yuvin_passport scripts tests docs pyproject.toml
git ls-files igm core dashboard benchmarks evals tools validation abduction embodiment extensions
```

For every listed path, classify it as retained/moved or delete. A path is deleted only when it is absent from the closure manifest, package data, selected scripts, canonical tests, and documentation link targets. Record the reviewed command in the commit message/body; do not use a wildcard recursive deletion.

- [ ] **Step 3: Delete legacy routes and services first**

Use `git rm --` on explicit paths for chat, task/agent, control room, daemon, capability packs, Company OS, Company memory, organs, and direct effectors. After this batch run:

```powershell
pytest tests/test_yuvin_only_boundary.py tests/test_yuvin_route_inventory.py tests/test_yuvin_service_container.py -q
```

Expected: no missing retained import and no unsupported live route.

- [ ] **Step 4: Delete non-product evaluation, benchmark, research, and historical documentation paths**

Use only the reviewed explicit list from Step 2. Move no data into a hidden `legacy`, `archive`, or `compatibility` directory; Git tag/history is the archive. Before deleting `docs/superpowers/` and old Worklog material, add the final extraction record in Task 12 so the active product docs describe current operation only.

- [ ] **Step 5: Make the physical-tree test green and commit each deletion batch**

Run:

```powershell
python scripts/check_yuvin_product_boundary.py
pytest tests/test_yuvin_only_boundary.py -q
git diff --check
```

Commit each independently verified batch, for example:

```powershell
git commit -m "chore: remove Yuvin historical agent and Company OS systems"
git commit -m "chore: remove Yuvin research and evaluation systems"
```

### Task 12: Reduce package metadata, release tooling, tests, and product documentation

**Files:**
- Modify: `pyproject.toml`
- Modify: `scripts/build_yuvin_release.py`
- Modify: `tests/test_yuvin_release_packaging.py`
- Modify: `tests/test_yuvin_documentation_contract.py`
- Modify: `scripts/build_yuvin_document_inventory.py`
- Modify: `docs/yuvin_document_inventory.v1.json`
- Modify: `README.md`, `PRODUCT.md`, `ARCHITECTURE.md`, `DIRECTORY_MAP.md`, `docs/README.md`, `docs/GETTING_STARTED.md`, `docs/ACTION_LIFECYCLE.md`, `docs/API_REFERENCE.md`, `docs/SECURITY_MODEL.md`, `docs/CONNECTORS.md`, `docs/ACTION_PACKS.md`, `docs/DEVELOPMENT.md`, `docs/YUVIN_OPERATOR_GUIDE.md`, `docs/YUVIN_DEPLOYMENT.md`
- Create: `docs/YUVIN_EXTRACTION_RELEASE_RECORD.md`

**Interfaces:**
- Consumes: the final namespace topology and archive reference.
- Produces: a Yuvin-only wheel/sdist, clean-install smoke receipt, and current product documentation with no legacy operational direction.

- [ ] **Step 1: Write failing reduced-artifact tests**

```python
def test_distribution_contains_only_yuvin_packages():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    includes = set(project["tool"]["setuptools"]["packages"]["find"]["include"])
    assert includes == {"yuvin*", "yuvin_passport*"}
    assert "igm" not in project["project"]["scripts"]


def test_built_artifact_contains_no_historical_namespace():
    import scripts.build_yuvin_release as release

    report = release.build_release_manifest()
    assert report["python_artifact_manifest"]["wheel"]["forbidden_content_count"] == 0
    assert report["python_artifact_manifest"]["wheel"]["historical_namespace_count"] == 0
```

- [ ] **Step 2: Reduce runtime dependencies and entry points**

Set author/product naming to Yuvin. Retain only dependencies used by final source: `pydantic`, `fastapi`, `python-multipart`, `uvicorn`, `httpx`, `typer`, `rich`, `pyyaml`, `cryptography`, and `PyNaCl`; retain `psycopg[binary,pool]` only in the `postgres` extra. Remove `numpy`, `google-genai`, `reportlab`, `requests`, ML/dense/mujoco/local/full extras, and the `igm` console script. Package discovery must be exactly `yuvin*` and `yuvin_passport*`.

Move package-data declarations to `yuvin.operator` console assets and `yuvin.connectors` GitHub/Stripe definitions, docs, package JSON, and schemas. Do not package Cloud IAM/Jira definitions or `dashboard` assets.

- [ ] **Step 3: Rewrite release tooling to inspect the final layout**

In `scripts/build_yuvin_release.py`, set required wheel paths to `yuvin/app.py`, `yuvin/service_container.py`, `yuvin/kernel/action_lifecycle.py`, `yuvin/connectors/github/connector.package.v1.json`, `yuvin/connectors/stripe/connector.package.v1.json`, and `yuvin/operator/static/console/index.html`. Add forbidden namespace parts `igm`, `core`, `dashboard`, `company_os`, `company_memory`, `research`, `benchmark`, `eval`, and `legacy`. The installed-wheel smoke must require `new_install_profile_id == "governance"`, `api_chat_status_code == 404`, and no non-product import.

- [ ] **Step 4: Rewrite documentation as current Yuvin operation only**

Remove operational references to `legacy_full`, IGM, Company OS, old compatibility profiles, legacy routes, benchmark/evaluation systems, and phase plans. Document the explicit `yuvin state export` then `yuvin state import` migration sequence, the single governance profile, the canonical lifecycle, selected connectors, operator routes, and honest Passport/qualification limitations. `YUVIN_EXTRACTION_RELEASE_RECORD.md` must name the archive branch/tag/full commit, retained product namespaces, removed system families, verification commands, and state-migration limitations without embedding historical code.

- [ ] **Step 5: Regenerate and test the reduced documentation inventory**

Run:

```powershell
python scripts/build_yuvin_document_inventory.py
pytest tests/test_yuvin_documentation_contract.py -q
```

Expected: every tracked current Markdown document is catalogued, all non-archived relative links resolve, and no deleted historical document remains in the inventory.

- [ ] **Step 6: Build and inspect artifacts, then commit**

Run:

```powershell
python scripts/build_yuvin_release.py --source-mode worktree
pytest tests/test_yuvin_release_packaging.py tests/test_yuvin_documentation_contract.py -q
git diff --check
```

Commit only the metadata, retained scripts/tests, inventory, and current product docs:

```powershell
git add pyproject.toml scripts tests docs README.md PRODUCT.md ARCHITECTURE.md DIRECTORY_MAP.md CHANGELOG.md yuvin yuvin_passport
git commit -m "chore: package Yuvin as a single governance product"
```

### Task 13: Run final closed-loop verification and publish the removal receipt

**Files:**
- Modify: `docs/YUVIN_EXTRACTION_RELEASE_RECORD.md`
- Modify: `WORKLOG.md` only if it remains in the final allowlisted product tree; otherwise include the closeout in the release record before the documentation-prune commit
- Test: complete retained test suite, package build, clean install, AST boundary scan, route inventory, static asset check, and state migration fixture

**Interfaces:**
- Consumes: final active repository and immutable pre-extraction archive.
- Produces: a release record that states proven facts only and a final commit that can be checked out independently of the archive.

- [ ] **Step 1: Run full source-bound product verification**

Run:

```powershell
python scripts/check_yuvin_product_boundary.py
python scripts/build_yuvin_dependency_closure.py --verify yuvin/retained_module_closure.v1.json
pytest -q
python scripts/build_yuvin_release.py --source-mode git_archive
git diff --check
```

Expected: every command exits `0`; the final package builds from a clean Git archive and no wheel/sdist member contains a removed namespace.

- [ ] **Step 2: Run the canonical behavioral regression set explicitly**

Run:

```powershell
pytest tests/test_canonical_action_flow.py tests/test_action_closure_runtime.py tests/test_action_closure_worker_runtime.py tests/test_yuvin_service_container.py tests/test_yuvin_route_inventory.py tests/test_yuvin_only_boundary.py tests/test_yuvin_state_migration.py tests/test_yuvin_github_action_pack_runtime.py tests/test_github_real_connector.py tests/test_stripe_webhook_ingress_v2.py -q
```

Expected: proposal-to-`VERIFIED`, duplicate prevention, revocation before dispatch, crash recovery, exact readback, settlement, compensation, selected connector qualification, and state migration all pass without historical imports.

- [ ] **Step 3: Inspect archive recoverability and active-tree absence**

Run:

```powershell
git show --quiet --format=fuller yuvin-pre-only-extraction-v1
git ls-tree -r --name-only HEAD | Select-String '^(igm|core|dashboard|benchmarks|evals|tools|extensions)/'
git ls-tree -r --name-only archive/pre-yuvin-only-extraction -- igm core dashboard | Select-Object -First 20
```

Expected: the active-tree search has no output; the archive still exposes the removed historical paths.

- [ ] **Step 4: Complete the release record with real evidence only**

Fill each release-record field with actual command, commit/tag, pass/fail result, and limitation. Include `enterprise_release_qualified=false` unless independent production certification exists; do not infer it from code extraction.

- [ ] **Step 5: Commit closeout and preserve unrelated dirty files**

```powershell
git add docs/YUVIN_EXTRACTION_RELEASE_RECORD.md WORKLOG.md
git commit -m "docs: record Yuvin-only extraction verification"
git status --short
```

Expected: only the user-owned pilot proof report changes remain dirty. Do not add them to this commit.
