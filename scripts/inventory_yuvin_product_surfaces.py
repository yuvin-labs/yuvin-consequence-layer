"""Emit the Phase 6 Yuvin product-surface inventory."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from yuvin.app import create_yuvin_app
from yuvin.app_settings import YuvinAppSettings


def build_inventory(*, profile_id: str = "", surface_mode: str = "", state_root: str = "") -> dict[str, Any]:
    overrides: dict[str, Any] = {}
    if profile_id:
        overrides["profile_id"] = profile_id
    if surface_mode:
        overrides["surface_mode"] = surface_mode
    if state_root:
        root = Path(state_root)
        overrides["state_root"] = str(root)
        overrides["action_db_path"] = str(root / "action_state.sqlite3")
    settings = YuvinAppSettings.resolve(overrides)
    app = create_yuvin_app(settings=settings)
    return {
        "schema_version": "yuvin.product_surface_inventory.v1",
        "settings": settings.diagnostic_dict(),
        "settings_hash": settings.settings_hash(),
        "route_inventory": app.state.yuvin_route_inventory,
        "container_ownership": app.state.yuvin_container_ownership,
        "surface_registry_hash": app.state.yuvin_surface_registry.stable_hash(),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Inventory Yuvin product surfaces")
    parser.add_argument("--profile", default="")
    parser.add_argument("--surface-mode", default="")
    parser.add_argument("--state-root", default="")
    parser.add_argument("--out", default="")
    args = parser.parse_args()
    payload = build_inventory(profile_id=args.profile, surface_mode=args.surface_mode, state_root=args.state_root)
    text = json.dumps(payload, indent=2, sort_keys=True)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(text + "\n", encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()
