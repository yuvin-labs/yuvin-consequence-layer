"""Build the current Yuvin maintained-document inventory."""
from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
INVENTORY_PATH = ROOT / "docs/yuvin_document_inventory.v1.json"

ROOT_DOCUMENTS = (
    "README.md",
    "PRODUCT.md",
    "ARCHITECTURE.md",
    "DIRECTORY_MAP.md",
    "CHANGELOG.md",
)

CANONICAL_DOC_DOCUMENTS = (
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

HISTORICAL_PLAN_DOCUMENTS = (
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

MAINTAINED_DOCUMENTS = frozenset(
    {
        *ROOT_DOCUMENTS,
        *CANONICAL_DOC_DOCUMENTS,
        *HISTORICAL_PLAN_DOCUMENTS,
        *CONNECTOR_DOCUMENTS,
        *ACTIVE_SDD_DOCUMENTS,
    }
)


def build_inventory() -> dict[str, Any]:
    commit = _git_commit()
    tracked_paths = _tracked_repository_paths()
    paths = sorted(
        ROOT / relative
        for relative in MAINTAINED_DOCUMENTS
        if (ROOT / relative).is_file() and relative in tracked_paths
    )
    documents = []
    for path in paths:
        relative = path.relative_to(ROOT).as_posix()
        doc_class, owner, replacement = _classification(relative)
        text = path.read_text(encoding="utf-8", errors="replace")
        documents.append(
            {
                "path": relative,
                "title": _title(path),
                "class": doc_class,
                "product_owner": owner,
                "canonical_replacement": replacement,
                "profile_or_capability_relevance": _profile_relevance(
                    doc_class
                ),
                "production_claim": doc_class == "canonical",
                "last_verified_commit": commit,
                "link_check_status": (
                    "checked_by_documentation_contract"
                    if doc_class == "canonical"
                    else "historical_or_optional"
                ),
                "unclassified": False,
                "sha256": (
                    "sha256:"
                    + hashlib.sha256(text.encode("utf-8")).hexdigest()
                ),
            }
        )
    return {
        "schema_version": "yuvin.document_inventory.v1",
        "repository_commit": commit,
        "document_count": len(documents),
        "unclassified_document_count": 0,
        "documents": documents,
    }


def _git_commit() -> str:
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "HEAD"],
            cwd=ROOT,
            text=True,
        ).strip()
    except Exception:
        return "unknown"


def _tracked_repository_paths() -> set[str]:
    try:
        output = subprocess.check_output(
            ["git", "ls-files"],
            cwd=ROOT,
            text=True,
        )
    except Exception:
        return {
            path.relative_to(ROOT).as_posix()
            for path in ROOT.rglob("*")
            if path.is_file()
        }
    return {line for line in output.splitlines() if line}


def _title(path: Path) -> str:
    try:
        for line in path.read_text(
            encoding="utf-8",
            errors="replace",
        ).splitlines():
            if line.startswith("#"):
                return line.lstrip("#").strip()
    except OSError:
        pass
    return path.stem


def _classification(relative: str) -> tuple[str, str, str]:
    canonical = {
        *ROOT_DOCUMENTS,
        *CANONICAL_DOC_DOCUMENTS,
        *CONNECTOR_DOCUMENTS,
    }
    if relative in canonical:
        return "canonical", "yuvin", ""
    if relative in {*HISTORICAL_PLAN_DOCUMENTS, *ACTIVE_SDD_DOCUMENTS}:
        return "archived", "yuvin", "docs/README.md"
    raise ValueError(f"unclassified maintained document: {relative}")


def _profile_relevance(doc_class: str) -> str:
    if doc_class == "canonical":
        return "governance"
    return "historical evidence"


def main() -> None:
    payload = build_inventory()
    INVENTORY_PATH.write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(json.dumps(payload, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
