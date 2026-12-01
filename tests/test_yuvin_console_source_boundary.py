from __future__ import annotations

from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
UI_ROOT = ROOT / "yuvin" / "operator" / "ui"


def test_only_the_product_console_screens_remain_in_the_compiled_source_tree() -> None:
    screen_names = {
        path.name
        for path in (UI_ROOT / "src" / "screens").glob("*.tsx")
        if not path.name.endswith(".test.tsx")
    }

    assert screen_names == {
        "ActionCasesSection.tsx",
        "ConnectorWorkspace.tsx",
        "ConsoleNext.tsx",
        "InvestigationPanel.tsx",
    }
    assert not (UI_ROOT / "src" / "app" / "Shell.tsx").exists()


def test_product_console_uses_its_bounded_router_by_its_real_name() -> None:
    source_root = UI_ROOT / "src"
    source_paths = [
        *source_root.rglob("*.ts"),
        *source_root.rglob("*.tsx"),
        UI_ROOT / "vite.config.ts",
        UI_ROOT / "tsconfig.json",
    ]
    offenders = [
        str(path.relative_to(ROOT))
        for path in source_paths
        if path.is_file() and "react-router-dom" in path.read_text(encoding="utf-8")
    ]

    assert offenders == []


def test_console_next_is_composed_instead_of_retaining_the_action_case_god_block() -> None:
    source = (UI_ROOT / "src" / "screens" / "ConsoleNext.tsx").read_text(
        encoding="utf-8"
    )

    assert "function ActionCasesSection" not in source
    assert len(source.splitlines()) < 1_000
