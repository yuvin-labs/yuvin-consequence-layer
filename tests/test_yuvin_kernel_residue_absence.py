from __future__ import annotations

import ast
import importlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
DELETED_MODULES = (
    "yuvin.kernel.organ_registry",
    "yuvin.kernel.proposal_normalizer",
    "yuvin.kernel.optional_provider_contracts",
    "yuvin.kernel.operating_contracts",
    "yuvin.kernel.fluid.capability",
    "yuvin.kernel.idle.cap_reaper",
    "yuvin.kernel.security.authority_kernel",
    "yuvin.kernel.agent_proposals",
)
FORBIDDEN_IMPORTS = frozenset(DELETED_MODULES)
FORBIDDEN_SOURCE_OR_CONFIG_TEXT = (
    "IGM_",
    "Agent OS",
    "Company OS",
    "optional_provider",
    "organ_registry",
    "proposal_normalizer",
    "operating_contracts",
    "fluid.capability",
    "fluid/capability",
    "cap_reaper",
)
PRODUCTION_SOURCE_OR_CONFIG_SUFFIXES = frozenset(
    {".cfg", ".ini", ".json", ".py", ".toml", ".yaml", ".yml"}
)
AUDIT_ONLY_CONFIG_PATHS = frozenset(
    {"yuvin/retained_module_relocation_ledger.v1.json"}
)
ALLOWED_SERIALIZED_CONTRACT_TEXT = {
    "yuvin/kernel/action_evidence_contracts.py": (
        '"yuvin.optional_provider_contracts.v1"',
    )
}


def _imported_modules(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)
            imported.update(
                f"{node.module}.{alias.name}"
                for alias in node.names
                if alias.name != "*"
            )
    return imported


@pytest.mark.parametrize("module_name", DELETED_MODULES)
def test_noncanonical_kernel_module_is_physically_absent(module_name):
    with pytest.raises(ModuleNotFoundError):
        importlib.import_module(module_name)


def test_production_source_and_closure_have_no_noncanonical_dependency():
    findings: list[str] = []
    for path in sorted((ROOT / "yuvin").rglob("*")):
        if not path.is_file() or path.suffix.lower() not in PRODUCTION_SOURCE_OR_CONFIG_SUFFIXES:
            continue
        relative = path.relative_to(ROOT).as_posix()
        if relative in AUDIT_ONLY_CONFIG_PATHS:
            continue
        text = path.read_text(encoding="utf-8")
        for allowed in ALLOWED_SERIALIZED_CONTRACT_TEXT.get(relative, ()):
            text = text.replace(allowed, "")
        for token in FORBIDDEN_SOURCE_OR_CONFIG_TEXT:
            if token in text:
                findings.append(f"{relative}:forbidden_text:{token}")
        if path.suffix.lower() == ".py":
            for imported in sorted(_imported_modules(path)):
                if any(
                    imported == forbidden or imported.startswith(forbidden + ".")
                    for forbidden in FORBIDDEN_IMPORTS
                ):
                    findings.append(f"{relative}:forbidden_import:{imported}")

    closure_text = (ROOT / "yuvin" / "retained_module_closure.v1.json").read_text(
        encoding="utf-8"
    )
    for module_name in DELETED_MODULES:
        module_path = module_name.replace(".", "/") + ".py"
        if module_path in closure_text:
            findings.append(f"yuvin/retained_module_closure.v1.json:{module_path}")

    assert findings == []


@pytest.mark.parametrize(
    ("platform_name", "expected_without_opt_in"),
    (("nt", "windows_dpapi"), ("posix", "plaintext_compat")),
)
def test_local_secret_plaintext_opt_in_is_yuvin_named_only(
    monkeypatch, platform_name, expected_without_opt_in
):
    import yuvin.kernel.security.local_secret_storage as secret_storage

    monkeypatch.setattr(os, "name", platform_name)
    monkeypatch.delenv("YUVIN_ALLOW_PLAINTEXT_LOCAL_SECRETS", raising=False)
    monkeypatch.setenv("IGM_ALLOW_PLAINTEXT_LOCAL_SECRETS", "1")
    assert secret_storage.plaintext_local_secrets_allowed() is False
    assert secret_storage.local_secret_backend() == expected_without_opt_in

    monkeypatch.setenv("YUVIN_ALLOW_PLAINTEXT_LOCAL_SECRETS", "true")
    assert secret_storage.plaintext_local_secrets_allowed() is True
    assert secret_storage.local_secret_backend() == "plaintext_compat"


def test_public_proposal_api_exposes_only_canonical_action_candidates():
    import yuvin.proposals as proposals

    assert not {
        "CellProposal",
        "SubCellProposal",
        "ProposalFirewall",
        "ProposalQuarantineRecord",
    } & set(proposals.__all__)


def test_receipt_readback_and_reason_code_contracts_use_yuvin_schemas_only():
    import yuvin.kernel.contracts as contracts
    import yuvin.kernel.readback as readback
    import yuvin.kernel.reason_codes as reason_codes
    import yuvin.kernel.receipt_ledger as receipt_ledger

    assert getattr(contracts, "GOVERNANCE_RECEIPT_SCHEMA_VERSION", None) == (
        "yuvin.governance.receipt.v1"
    )
    assert getattr(readback, "YUVIN_READBACK_SCHEMA_VERSION", None) == (
        "yuvin.readback.v1"
    )
    assert getattr(reason_codes, "YUVIN_REASON_CODES_SCHEMA_VERSION", None) == (
        "yuvin.reason_codes.v1"
    )
    assert getattr(receipt_ledger, "YUVIN_RECEIPT_LEDGER_SCHEMA_VERSION", None) == (
        "yuvin.governance.receipt_ledger.v1"
    )
    exported = {
        *getattr(contracts, "__all__", ()),
        *getattr(readback, "__all__", ()),
        *getattr(reason_codes, "__all__", ()),
        *getattr(receipt_ledger, "__all__", ()),
    }
    assert not any(name.startswith("AgentOS") for name in exported)
    assert not any(name.startswith("AGENT_OS") for name in exported)


def test_runtime_mode_ignores_retired_igm_environment_spelling():
    from yuvin.kernel.product_readiness import runtime_mode_from_env

    assert runtime_mode_from_env({"IGM_RUNTIME_MODE": "production"}) == "dev"
    assert runtime_mode_from_env({"YUVIN_RUNTIME_MODE": "production"}) == "production"


def test_yuvin_app_import_does_not_load_deleted_kernel_modules():
    script = (
        "import json, sys\n"
        "import yuvin.app\n"
        "deleted = " + repr(DELETED_MODULES) + "\n"
        "print(json.dumps(sorted(name for name in deleted if name in sys.modules)))\n"
    )
    completed = subprocess.run(
        [sys.executable, "-c", script],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    )

    assert json.loads(completed.stdout) == []
