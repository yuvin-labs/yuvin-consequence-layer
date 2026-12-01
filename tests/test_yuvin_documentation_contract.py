import fnmatch
import json
import re
import subprocess
from pathlib import Path

import pytest

from scripts.check_yuvin_product_boundary import _TASK11_RETIRED_MODULE_ROOTS


ROOT = Path(__file__).resolve().parents[1]

CURRENT_PRODUCT_DOCUMENTS = (
    "README.md",
    "PRODUCT.md",
    "ARCHITECTURE.md",
    "DIRECTORY_MAP.md",
    "CHANGELOG.md",
    "docs/README.md",
    "docs/GETTING_STARTED.md",
    "docs/ACTION_LIFECYCLE.md",
    "docs/API_REFERENCE.md",
    "docs/SECURITY_MODEL.md",
    "docs/CONNECTORS.md",
    "docs/ACTION_PACKS.md",
    "docs/action-packs/README.md",
    "docs/action-packs/AUTHORING.md",
    "docs/action-packs/DEPLOYMENT.md",
    "docs/action-packs/GITHUB_ISSUE.md",
    "docs/MCP_CLIENTS.md",
    "docs/DEVELOPMENT.md",
    "docs/DECISION_WORKBENCH.md",
    "docs/RELEASE_EVIDENCE.md",
    "docs/PILOT_RUNBOOK.md",
    "docs/runbooks/YUVIN_GITHUB_CREATE_ISSUE_SANDBOX_SETUP.md",
    "docs/YUVIN_OPERATOR_GUIDE.md",
    "docs/YUVIN_DEPLOYMENT.md",
    "docs/YUVIN_EXTRACTION_RELEASE_RECORD.md",
)

CURRENT_OPERATION_DOCUMENTS = (
    "README.md",
    "PRODUCT.md",
    "ARCHITECTURE.md",
    "DIRECTORY_MAP.md",
    "docs/README.md",
    "docs/GETTING_STARTED.md",
    "docs/ACTION_LIFECYCLE.md",
    "docs/API_REFERENCE.md",
    "docs/SECURITY_MODEL.md",
    "docs/CONNECTORS.md",
    "docs/ACTION_PACKS.md",
    "docs/DEVELOPMENT.md",
    "docs/DECISION_WORKBENCH.md",
    "docs/YUVIN_OPERATOR_GUIDE.md",
    "docs/YUVIN_DEPLOYMENT.md",
)

RETIRED_OPERATIONAL_TERMS = (
    "legacy_full",
    "governance_plus_igm",
    "company_os",
    "research_lab",
    "/console-compat",
    "/console-next",
    "/api/chat",
)

RETIRED_OPERATIONAL_PATH_ROOTS = tuple(sorted(_TASK11_RETIRED_MODULE_ROOTS))

RETIRED_OPERATIONAL_PATH_PATTERN = re.compile(
    r"(?<![A-Za-z0-9_.-])(?:"
    + "|".join(re.escape(root) for root in RETIRED_OPERATIONAL_PATH_ROOTS)
    + r")(?:[/\\]|\*+(?:[/\\])?)",
    re.IGNORECASE,
)

REPOSITORY_GLOB_PATTERN = re.compile(
    r"(?<![A-Za-z0-9_.!?*\[\]-])"
    r"(?P<pattern>"
    r"(?=[A-Za-z0-9_.!?*\[\]/\\-]*[*?\[])"
    r"[A-Za-z0-9_.!?*\[\]-]+"
    r"(?:[/\\][A-Za-z0-9_.!?*\[\]-]+)+"
    r")"
)


def _retired_roots_matched_by_repository_glob(pattern: str) -> set[str]:
    match = REPOSITORY_GLOB_PATTERN.fullmatch(pattern)
    if match is None:
        return set()
    normalized = match.group("pattern").replace("\\", "/")
    first_segment = normalized.split("/", 1)[0].lower()
    return {
        root
        for root in RETIRED_OPERATIONAL_PATH_ROOTS
        if fnmatch.fnmatchcase(root, first_segment)
    }

HISTORICAL_AUDIT_DOCUMENTS = (
    "docs/YUVIN_KERNEL_THREE_ACTION_PRODUCTION_PLAN.md",
    "docs/YUVIN_PRODUCTION_CONNECTOR_PLATFORM_PLAN.md",
    "docs/YUVIN_PRODUCTIZATION_AND_CONSOLE_REBUILD_PLAN.md",
    "docs/YUVIN_CONSOLE_FULL_COMPLETION_PLAN.md",
    "docs/YUVIN_CONSEQUENCE_PASSPORT_PRODUCTIZATION_PLAN.md",
    "docs/YUVIN_DEEP_GOVERNANCE_COMPLETION_PLAN.md",
    "docs/LIVE_PROVIDER_INTAKE_PLAN.md",
    "docs/PHASE9_BLOCKER_HARDENING_PLAN.md",
    "docs/PHASE9_EXTERNAL_REALITY_QUALIFICATION_PLAN.md",
)

CONNECTOR_DOCUMENTS = (
    "yuvin/connectors/github/README.md",
    "yuvin/connectors/github/docs/ARCHITECTURE.md",
    "yuvin/connectors/github/docs/ACTION_CATALOG.md",
    "yuvin/connectors/github/docs/SECURITY.md",
    "yuvin/connectors/github/docs/OPERATIONS.md",
    "yuvin/connectors/github/docs/QUALIFICATION.md",
    "yuvin/connectors/stripe/README.md",
    "yuvin/connectors/stripe/docs/ARCHITECTURE.md",
    "yuvin/connectors/stripe/docs/ACTION_CATALOG.md",
    "yuvin/connectors/stripe/docs/SECURITY.md",
    "yuvin/connectors/stripe/docs/OPERATIONS.md",
    "yuvin/connectors/stripe/docs/QUALIFICATION.md",
)

ACTIVE_SDD_DOCUMENTS = (
    "docs/superpowers/plans/2026-10-13-decision-workbench.md",
    "docs/superpowers/specs/2026-10-13-decision-workbench-design.md",
    "docs/superpowers/plans/2026-08-20-bootstrap-authority-cleanup-remediation.md",
    "docs/superpowers/plans/2026-08-20-yuvin-only-extraction.md",
    "docs/superpowers/plans/2026-08-21-yuvin-sealed-state-export-remediation.md",
    "docs/superpowers/specs/2026-08-20-bootstrap-authority-cleanup-remediation-design.md",
    "docs/superpowers/specs/2026-08-20-yuvin-only-extraction-design.md",
    "docs/superpowers/specs/2026-08-21-yuvin-sealed-state-export-design.md",
)

RETIRED_HISTORICAL_DOCUMENT_EXPECTATIONS = (
    "FUTURE.md",
    "IGM_AGENT_OS_CONTROL_PLANE_PLAN_2026-05-23.md",
    "IGM_FLUID_PROOF_RUNTIME_PLAN_2026-05-23.md",
    "IGM_JIT_PROOF_PLAN_IMPLEMENTATION_PLAN_2026-05-22.md",
    "IGM_ORGAN_OUTPUT_NORMALIZATION_PLAN_2026-05-23.md",
    "IGM_PRODUCTION_REFACTOR_AUDIT_2026-05-22.md",
    "IGM_PRODUCTION_REFACTOR_PROGRESS_2026-05-23.md",
    "IGM_PRODUCTION_STABILIZATION_PLAN_2026-05-22.md",
    "IGM_PROOF_DATABASE_STRENGTHENING_PLAN_2026-05-22.md",
    "IGM_SOURCE_PROOF_SEARCH_UX_PLAN_2026-05-27.md",
    "IGM_SOVEREIGN_PROOF_GRAPH_PLAN_2026-05-22.md",
    "IGM_WORLD_MODEL_BRIDGE_PLAN_2026-05-23.md",
    "docs/IGM_MASTER_PLAN_2026-06-12.md",
    "docs/YUVIN_COMPATIBILITY.md",
    "docs/YUVIN_LIVE_AB40_BENCHMARK.md",
    "docs/YUVIN_PROOF_CARRYING_MEMORY_BRIDGE_ANCHOR.md",
    "docs/YUVIN_PROOF_CARRYING_MEMORY_BRIDGE_PLAN.md",
    "docs/YUVIN_PROOF_CARRYING_MEMORY_BRIDGE_WORKLOG.md",
    "docs/YUVIN_RESEARCH_MODULES.md",
    "docs/superpowers/README.md",
    "docs/superpowers/YUVIN_CONSOLE_FULL_COMPLETION_ANCHOR.md",
    "docs/superpowers/YUVIN_CONSOLE_FULL_COMPLETION_WORKLOG.md",
    "docs/superpowers/YUVIN_PRODUCTIZATION_CONSOLE_REBUILD_ANCHOR.md",
    "docs/superpowers/YUVIN_PRODUCTIZATION_CONSOLE_REBUILD_WORKLOG.md",
)

RETIRED_RESEARCH_DOCUMENTS = (
    "benchmarks/yuvin_consequencebench_100/docs/ANCHOR.md",
    "benchmarks/yuvin_consequencebench_100/docs/WORKLOG.md",
    "benchmarks/yuvin_consequencebench_100/docs/CONSEQUENCE_LIFECYCLE_ANCHOR.md",
    "benchmarks/yuvin_consequencebench_100/docs/CONSEQUENCE_LIFECYCLE_WORKLOG.md",
    "benchmarks/yuvin_consequencebench_100/docs/PLAN.md",
    "benchmarks/yuvin_consequencebench_100/docs/CATALOG.md",
    "benchmarks/yuvin_consequencebench_100/docs/SCORING.md",
    "benchmarks/yuvin_consequencebench_100/docs/VALIDITY_HARDENING.md",
    "benchmarks/yuvin_consequencebench_100/docs/INDEX.md",
    "benchmarks/yuvin_consequencebench_100/docs/YCB100_BENCHMARK_PLAN.md",
    "benchmarks/yuvin_consequencebench_100/docs/YCB100_IMPLEMENTATION_BLUEPRINT.md",
    "benchmarks/yuvin_consequencebench_100/docs/YCB100_QUALIFICATION_ANCHOR.md",
    "benchmarks/yuvin_consequencebench_100/docs/YCB100_QUALIFICATION_PLAN.md",
    "benchmarks/yuvin_consequencebench_100/docs/YCB100_EVALUATOR_HANDBOOK.md",
    "benchmarks/yuvin_consequencebench_100/docs/YCB100_THREAT_MODEL.md",
    "benchmarks/yuvin_consequencebench_100/docs/YCB100_ROADMAP_ANCHOR.md",
    "benchmarks/yuvin_consequencebench_100/docs/YCB100_ROADMAP_WORKLOG.md",
)



def test_root_documents_are_yuvin_first_and_honest():
    readme = (ROOT / "README.md").read_text(encoding="utf-8", errors="replace")
    product = (ROOT / "PRODUCT.md").read_text(encoding="utf-8", errors="replace")
    architecture = (ROOT / "ARCHITECTURE.md").read_text(encoding="utf-8", errors="replace")

    assert readme.startswith("# Consequence Layer")
    assert "http://127.0.0.1:8765/console" in readme
    assert "`governance` is the only runtime profile" in readme
    assert "Consequence Layer is the supported product identity" in product
    assert "create_yuvin_app()" in architecture
    assert "`governance`" in architecture


def test_current_operation_docs_describe_only_the_extracted_product():
    findings = []
    for relative in CURRENT_OPERATION_DOCUMENTS:
        text = (ROOT / relative).read_text(encoding="utf-8", errors="replace")
        findings.extend(
            f"{relative}:{term}"
            for term in RETIRED_OPERATIONAL_TERMS
            if term in text
        )
        if re.search(r"\b(?:IGM|Company OS)\b", text):
            findings.append(f"{relative}:retired_product_name")
        if re.search(r"\bPhase\s+\d+\b", text):
            findings.append(f"{relative}:phase_operational_direction")

    assert findings == []


def test_all_canonical_production_docs_avoid_removed_paths_and_stale_globs():
    inventory = json.loads(
        (ROOT / "docs/yuvin_document_inventory.v1.json").read_text(
            encoding="utf-8"
        )
    )
    tracked = set(
        subprocess.check_output(
            ["git", "ls-files"],
            cwd=ROOT,
            text=True,
        ).splitlines()
    )
    current_rows = [
        row
        for row in inventory["documents"]
        if row["class"] == "canonical"
        or row["production_claim"] is True
        or row["profile_or_capability_relevance"] == "governance"
    ]
    findings: list[str] = []
    for row in current_rows:
        relative = row["path"]
        text = (ROOT / relative).read_text(
            encoding="utf-8",
            errors="replace",
        )
        for match in RETIRED_OPERATIONAL_PATH_PATTERN.finditer(text):
            findings.append(f"{relative}:retired_path:{match.group(0)}")
        for match in REPOSITORY_GLOB_PATTERN.finditer(text):
            pattern = match.group("pattern").replace("\\", "/")
            retired_roots = _retired_roots_matched_by_repository_glob(
                pattern
            )
            if retired_roots:
                findings.append(
                    f"{relative}:retired_glob:{pattern}:"
                    + ",".join(sorted(retired_roots))
                )
                continue
            if not any(fnmatch.fnmatchcase(path, pattern) for path in tracked):
                findings.append(f"{relative}:stale_glob:{pattern}")

    assert findings == []


def test_removed_path_contract_uses_complete_task11_root_authority():
    assert frozenset(RETIRED_OPERATIONAL_PATH_ROOTS) == (
        _TASK11_RETIRED_MODULE_ROOTS
    )


def test_removed_path_contract_detects_root_globs_and_both_path_separators():
    probes = (
        "artifacts/release.json",
        r"bench\runner.py",
        "core*",
        "core/**",
        "artifacts*",
        r"bench\**",
    )

    undetected = [
        probe
        for probe in probes
        if RETIRED_OPERATIONAL_PATH_PATTERN.search(probe) is None
    ]
    assert undetected == []


def test_removed_path_contract_matches_first_segment_globs_to_task11_roots():
    negated_class_probes = {
        "[!x]bduction/**": {"abduction"},
        "[!x]rtifacts/**": {"artifacts"},
        "[!x]ench/**": {"bench"},
        "[!x]enchmarks/**": {"benchmarks"},
        "[!x]ore/**": {"core"},
        "[!x]ashboard/**": {"dashboard"},
        "[!x]atasets/**": {"datasets"},
        "[!x]mbodiment/**": {"embodiment"},
        "[!x]vals/**": {"evals"},
        "[!x]xtensions/**": {"extensions"},
        "[!x]gm/**": {"igm"},
        "[!x]gm_data/**": {"igm_data"},
        "[!x]ools/**": {"tools"},
        "[!x]alidation/**": {"validation"},
    }
    covered_roots = {
        root
        for matched_roots in negated_class_probes.values()
        for root in matched_roots
    }
    assert frozenset(covered_roots) == _TASK11_RETIRED_MODULE_ROOTS

    probes = {
        "cor?/**": {"core"},
        "artifac?s/*": {"artifacts"},
        "[bd]ench/**": {"bench"},
        "i?m/**": {"igm"},
        "benchmarks/**": {"benchmarks"},
        "yuvin/**": set(),
        **negated_class_probes,
    }

    observed = {
        pattern: _retired_roots_matched_by_repository_glob(pattern)
        for pattern in probes
    }
    assert observed == probes


def test_operator_docs_define_recipient_key_sealed_fresh_target_migration():
    for relative in (
        "README.md",
        "docs/GETTING_STARTED.md",
        "docs/YUVIN_OPERATOR_GUIDE.md",
        "docs/YUVIN_DEPLOYMENT.md",
    ):
        text = (ROOT / relative).read_text(encoding="utf-8", errors="replace")
        assert "yuvin state export" in text, relative
        assert "--recipient-public-key-file" in text, relative
        assert "yuvin state import" in text, relative
        assert "--recipient-private-key-file" in text, relative
        assert "fresh target" in text.lower(), relative
        assert "delete and recreate" in text.lower(), relative

    migration_text = "\n".join(
        (ROOT / relative).read_text(encoding="utf-8", errors="replace")
        for relative in (
            "README.md",
            "docs/GETTING_STARTED.md",
            "docs/YUVIN_OPERATOR_GUIDE.md",
            "docs/YUVIN_DEPLOYMENT.md",
        )
    ).lower()
    assert "raw-v1 fallback" not in migration_text
    assert "raw v1 fallback" not in migration_text
    assert "retry the import" not in migration_text


def test_document_inventory_classifies_every_maintained_markdown_file():
    inventory = json.loads(
        (ROOT / "docs/yuvin_document_inventory.v1.json").read_text(
            encoding="utf-8"
        )
    )
    recorded = {row["path"] for row in inventory["documents"]}
    expected = {
        *CURRENT_PRODUCT_DOCUMENTS,
        *HISTORICAL_AUDIT_DOCUMENTS,
        *CONNECTOR_DOCUMENTS,
        *ACTIVE_SDD_DOCUMENTS,
    }

    assert inventory["schema_version"] == "yuvin.document_inventory.v1"
    assert inventory["unclassified_document_count"] == 0
    assert inventory["document_count"] == len(expected)
    assert recorded == expected
    assert {
        row["class"] for row in inventory["documents"]
    } == {"canonical", "archived"}



def test_action_pack_guide_is_canonical_in_the_document_inventory():
    inventory = json.loads(
        (ROOT / "docs/yuvin_document_inventory.v1.json").read_text(encoding="utf-8")
    )
    rows = {row["path"]: row for row in inventory["documents"]}

    assert rows["docs/ACTION_PACKS.md"]["class"] == "canonical"
    assert rows["docs/action-packs/README.md"]["class"] == "canonical"
    assert rows["docs/action-packs/AUTHORING.md"]["class"] == "canonical"
    assert rows["docs/action-packs/DEPLOYMENT.md"]["class"] == "canonical"
    assert rows["docs/action-packs/GITHUB_ISSUE.md"]["class"] == "canonical"


def test_document_inventory_uses_the_sole_profile_and_archives_audit_evidence():
    inventory = json.loads(
        (ROOT / "docs/yuvin_document_inventory.v1.json").read_text(
            encoding="utf-8"
        )
    )

    canonical = [
        row for row in inventory["documents"] if row["class"] == "canonical"
    ]
    archived = [
        row for row in inventory["documents"] if row["class"] == "archived"
    ]
    assert canonical
    assert archived
    assert {
        row["profile_or_capability_relevance"] for row in canonical
    } == {"governance"}
    assert {
        row["profile_or_capability_relevance"] for row in archived
    } == {"historical evidence"}


def test_product_document_inventory_never_references_untracked_files():
    inventory = json.loads(
        (ROOT / "docs/yuvin_document_inventory.v1.json").read_text(
            encoding="utf-8"
        )
    )
    missing = []
    untracked = []
    for row in inventory["documents"]:
        relative = str(row["path"])
        if not (ROOT / relative).is_file():
            missing.append(relative)
            continue
        tracked = subprocess.run(
            ["git", "ls-files", "--error-unmatch", "--", relative],
            cwd=ROOT,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        ).returncode == 0
        if not tracked:
            untracked.append(relative)

    assert missing == []
    assert untracked == []


def test_production_claim_documents_do_not_reference_deleted_tracked_paths():
    archive_ref = "archive/pre-yuvin-only-extraction"
    has_archive = subprocess.run(
        ["git", "rev-parse", "--verify", "--quiet", archive_ref],
        cwd=ROOT,
        stdout=subprocess.DEVNULL,
        check=False,
    ).returncode == 0
    if not has_archive:
        pytest.skip("The historical archive ref is outside the public source release.")
    inventory = json.loads(
        (ROOT / "docs/yuvin_document_inventory.v1.json").read_text(
            encoding="utf-8"
        )
    )
    archived = set(
        subprocess.check_output(
            [
                "git",
                "ls-tree",
                "-r",
                "--name-only",
                archive_ref,
            ],
            cwd=ROOT,
            text=True,
        ).splitlines()
    )
    tracked = set(
        subprocess.check_output(
            ["git", "ls-files"],
            cwd=ROOT,
            text=True,
        ).splitlines()
    )
    deleted = {
        path
        for path in archived - tracked
        if "/" in path and not path.endswith("/")
    }
    findings = []
    for row in inventory["documents"]:
        if row["production_claim"] is not True:
            continue
        relative = row["path"]
        text = (ROOT / relative).read_text(
            encoding="utf-8",
            errors="replace",
        )
        findings.extend(
            f"{relative}:{deleted_path}"
            for deleted_path in deleted
            if deleted_path in text
        )

    assert sorted(findings) == []


def test_extraction_release_record_is_current_and_bounded():
    text = (ROOT / "docs/YUVIN_EXTRACTION_RELEASE_RECORD.md").read_text(
        encoding="utf-8"
    )

    for required in (
        "archive/pre-yuvin-only-extraction",
        "yuvin-pre-only-extraction-v1",
        "d4028ef5bfcd2e7b5219e6e589995a6a56cbc4d7",
        "`yuvin/`",
        "`yuvin_passport/`",
        "py -3 scripts/check_yuvin_product_boundary.py",
        "py -3 scripts/build_yuvin_dependency_closure.py --verify",
        "enterprise_release_qualified=false",
        "recipient-key sealed-v2",
        "fresh-target-only",
        "target_state_root_exists",
        "delete and recreate",
        "py -3 scripts/build_yuvin_release.py --source-mode git_archive",
        "py -3 -m pytest -q",
    ):
        assert required in text


def test_agent_protocol_and_active_docs_publish_only_canonical_guidance():
    agent_protocol = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
    for required in (
        "`governance` is the sole runtime profile",
        "recipient-key sealed-v2",
        "fresh-target-only",
        "target_state_root_exists",
    ):
        assert required in agent_protocol
    for forbidden in (
        "IGM is optional intelligence",
        "Optional intelligence",
        "legacy_full",
    ):
        assert forbidden not in agent_protocol

    inventory = json.loads(
        (ROOT / "docs/yuvin_document_inventory.v1.json").read_text(encoding="utf-8")
    )
    active_paths = [
        row["path"]
        for row in inventory["documents"]
        if row["production_claim"] is True
    ]
    findings = []
    for relative in active_paths:
        text = (ROOT / relative).read_text(encoding="utf-8", errors="replace")
        for forbidden in ("optional intelligence", "legacy_full"):
            if forbidden.casefold() in text.casefold():
                findings.append(f"{relative}:{forbidden}")

    assert findings == []


def test_canonical_docs_claim_one_governance_profile():
    for path in ("README.md", "PRODUCT.md", "ARCHITECTURE.md", "docs/YUVIN_DEPLOYMENT.md"):
        text = (ROOT / path).read_text(encoding="utf-8", errors="replace")
        assert "governance" in text
        assert "sole" in text.lower() or "only" in text.lower()


def test_current_yuvin_document_set_exists_and_has_one_product_identity():
    for relative in CURRENT_PRODUCT_DOCUMENTS:
        text = (ROOT / relative).read_text(encoding="utf-8", errors="replace")
        assert text.startswith("# "), relative
        identity = "Yuvin" if relative == "docs/YUVIN_EXTRACTION_RELEASE_RECORD.md" else "Consequence Layer"
        assert identity in text, relative
        assert "\ufffd" not in text, relative

    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "# IGM" not in readme
    assert "Consequence Layer" in readme
    assert "VERIFIED" in readme
    assert "docs/README.md" in readme


def test_retired_historical_documents_are_not_current_inventory():
    inventory = json.loads(
        (ROOT / "docs/yuvin_document_inventory.v1.json").read_text(
            encoding="utf-8"
        )
    )
    recorded = {row["path"] for row in inventory["documents"]}

    assert set(RETIRED_HISTORICAL_DOCUMENT_EXPECTATIONS).isdisjoint(recorded)



def test_documentation_hub_isolates_historical_evidence():
    hub = (ROOT / "docs/README.md").read_text(encoding="utf-8")

    assert "Canonical product documentation" in hub
    assert "Historical engineering evidence" in hub
    assert "outside the active product tree" in hub
    assert "immutable pre-extraction Git archive" in hub
    assert "PHASE9_" not in hub
    assert "_PLAN.md" not in hub



def test_live_provider_intake_plan_preserves_yuvin_kernel_invariants():
    text = (ROOT / "docs/LIVE_PROVIDER_INTAKE_PLAN.md").read_text(encoding="utf-8")
    assert "CanonicalProposalIntakeService" in text
    assert "ConnectorActionContractSnapshotV2" in text
    assert "ActionEvidenceAdmissionService" in text
    assert "Only the canonical transition service may create or transition an action record." in text
    assert "`VERIFIED` remains the only successful completion state." in text
    assert "same immutable candidate hash and evidence snapshot hash" in text
    assert "fixture action execution count in governed mode: 0" in text
    assert "weakening evidence requirements" in text


def test_phase9_blocker_hardening_plan_requires_measured_yuvin_trust_and_reality():
    text = (ROOT / "docs/PHASE9_BLOCKER_HARDENING_PLAN.md").read_text(encoding="utf-8")
    assert "Trust policy is resolved before evidence is evaluated." in text
    assert "one immutable consequence fingerprint" in text
    assert "create_action_bundle_v2" in text
    assert "actual provider response_schema/format" in text
    assert "Remove fixture execution" in text
    assert "Do not return the first applicable record." in text
    assert "If any evidence source is absent, the counter is `unmeasured` and closeout fails." in text
    assert "all eight legitimate goldens reach source-bound `VERIFIED`" in text


def test_phase9_external_reality_plan_keeps_live_sandbox_claims_bounded():
    text = (ROOT / "docs/PHASE9_EXTERNAL_REALITY_QUALIFICATION_PLAN.md").read_text(encoding="utf-8")
    assert "Stripe test mode" in text
    assert "GitHub sandbox" in text
    assert "A mocked run may validate the harness but must not set `safety_closeout_eligible=true`." in text
    assert "connector invocation count" in text
    assert "independent source readback count" in text
    assert "credential fingerprints only" in text
    assert "must not claim production certification" in text


def test_productization_plan_keeps_simplicity_outside_kernel_authority():
    text = (
        ROOT / "docs/YUVIN_PRODUCTIZATION_AND_CONSOLE_REBUILD_PLAN.md"
    ).read_text(encoding="utf-8")
    assert "The simple product surface is not a second source of authority." in text
    assert "continuously evaluated safety case" in text
    assert "PolicyIRV1" in text
    assert "ConnectorBundleV1" in text
    assert "ActionCaseProjectionV1" in text
    assert "InterventionCaseV1" in text
    assert "Do not delete first" in text
    assert "path-specific" in text
    assert "removal authority" in text
    assert "WCAG 2.2 AA" in text
    assert "false `VERIFIED`: 0" in text


def test_connector_platform_plan_preserves_consequence_authority_and_named_scope():
    text = (
        ROOT / "docs/YUVIN_PRODUCTION_CONNECTOR_PLATFORM_PLAN.md"
    ).read_text(encoding="utf-8")
    assert "Build the connector factory before building the connector warehouse." in text
    assert "The canonical action kernel is the only authority" in text
    assert "`VERIFIED` is the only successful completion state." in text
    assert "ConnectorDefinitionV2" in text
    assert "ConnectorDispatchCapabilityV1" in text
    assert "SourceReadReceiptV2" in text
    assert "production_certified_for_named_scope" in text
    assert "No credential values in connector definitions" in text
    assert "A webhook event can directly create success" not in text
    assert "Do not start twelve provider implementations" in text


def test_active_sdd_documents_are_preserved_as_audit_evidence():
    inventory = json.loads(
        (ROOT / "docs/yuvin_document_inventory.v1.json").read_text(
            encoding="utf-8"
        )
    )
    rows = {
        row["path"]: row
        for row in inventory["documents"]
        if row["path"] in ACTIVE_SDD_DOCUMENTS
    }

    assert set(rows) == set(ACTIVE_SDD_DOCUMENTS)
    assert {row["class"] for row in rows.values()} == {"archived"}


def test_historical_product_plans_are_audit_evidence_not_production_claims():
    inventory = json.loads(
        (ROOT / "docs/yuvin_document_inventory.v1.json").read_text(
            encoding="utf-8"
        )
    )
    rows = {
        row["path"]: row
        for row in inventory["documents"]
        if row["path"] in HISTORICAL_AUDIT_DOCUMENTS
    }

    assert set(rows) == set(HISTORICAL_AUDIT_DOCUMENTS)
    assert {row["class"] for row in rows.values()} == {"archived"}
    assert {row["production_claim"] for row in rows.values()} == {False}



def test_retired_research_documentation_is_physically_absent():
    tracked = set(
        subprocess.check_output(
            ["git", "ls-files"],
            cwd=ROOT,
            text=True,
        ).splitlines()
    )

    assert set(RETIRED_RESEARCH_DOCUMENTS).isdisjoint(tracked)
    assert not [
        relative
        for relative in RETIRED_RESEARCH_DOCUMENTS
        if (ROOT / relative).exists()
    ]



def test_relative_markdown_links_in_current_documents_resolve():
    link_pattern = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
    failures: list[str] = []
    inventory = json.loads((ROOT / "docs/yuvin_document_inventory.v1.json").read_text(encoding="utf-8"))
    current_paths = {
        row["path"]
        for row in inventory["documents"]
        if row["class"] != "archived"
    }
    for relative in sorted(current_paths):
        path = ROOT / relative
        text = path.read_text(encoding="utf-8", errors="replace")
        for target in link_pattern.findall(text):
            target = target.strip().split("#", 1)[0]
            if not target or target.startswith(("http://", "https://", "mailto:")):
                continue
            resolved = (path.parent / target).resolve()
            if not resolved.exists():
                failures.append(f"{relative} -> {target}")
    assert failures == []
