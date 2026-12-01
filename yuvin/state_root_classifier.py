"""Fail-closed Phase 7 state-root classifier."""
from __future__ import annotations

import hashlib
import json
import os
import stat
from dataclasses import dataclass
from pathlib import Path

from yuvin.installation_profile import StateRootObservation
from yuvin.state_root_markers import marker_for_entry


def classify_state_root(state_root: str | Path) -> StateRootObservation:
    root = Path(state_root).expanduser()
    try:
        lexical = _observe_lexical_identity(root)
    except Exception:
        return StateRootObservation(
            classification="unavailable",
            root_existed=False,
            writable=False,
            failure_reason="state_root_identity_unavailable",
        )
    if lexical.failure_reason:
        return StateRootObservation(
            classification="unavailable",
            root_existed=lexical.root_stat is not None,
            writable=False,
            failure_reason=lexical.failure_reason,
        )
    root_stat = lexical.root_stat
    root_identity_hash = lexical.identity_hash
    if not root_identity_hash:
        return StateRootObservation(
            classification="unavailable",
            root_existed=root_stat is not None,
            writable=False,
            failure_reason="state_root_identity_unavailable",
        )
    if lexical.link_component:
        return StateRootObservation(
            classification="ambiguous",
            root_existed=True,
            writable=False,
            is_symlink_or_reparse_point=True,
            failure_reason=(
                "state_root_is_link"
                if lexical.link_component == lexical.lexical_path
                else "state_root_ancestor_is_link"
            ),
            root_identity_hash=root_identity_hash,
        )
    if root_stat is None:
        return StateRootObservation(
            classification="new",
            root_existed=False,
            writable=_parent_writable(root),
            root_identity_hash=root_identity_hash,
        )
    if not root.is_dir():
        return StateRootObservation(
            classification="unavailable",
            root_existed=True,
            writable=False,
            failure_reason="state_root_not_directory",
            root_identity_hash=root_identity_hash,
        )
    marker_ids: list[str] = []
    unknown_count = 0
    try:
        entries = list(root.iterdir())
    except OSError as exc:
        return StateRootObservation(
            classification="unavailable",
            root_existed=True,
            writable=False,
            failure_reason=f"iterdir_failed:{type(exc).__name__}",
            root_identity_hash=root_identity_hash,
        )
    for entry in entries:
        try:
            if entry.is_symlink():
                unknown_count += 1
                continue
        except OSError:
            unknown_count += 1
            continue
        marker = marker_for_entry(entry.name)
        if marker is None:
            unknown_count += 1
            continue
        marker_ids.append(marker.marker_id)
    if unknown_count:
        classification = "ambiguous"
    elif marker_ids and set(marker_ids) != {"installation_claim_lock"}:
        classification = "existing"
    else:
        classification = "new"
    return StateRootObservation(
        classification=classification,
        marker_ids=tuple(marker_ids),
        unknown_entry_count=unknown_count,
        root_existed=True,
        writable=_dir_writable(root),
        is_symlink_or_reparse_point=False,
        root_identity_hash=root_identity_hash,
    )


def _is_link_or_reparse_point(root_stat: os.stat_result) -> bool:
    if stat.S_ISLNK(root_stat.st_mode):
        return True
    file_attributes = int(getattr(root_stat, "st_file_attributes", 0) or 0)
    reparse_attribute = int(getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0) or 0)
    return bool(reparse_attribute and file_attributes & reparse_attribute)


@dataclass(frozen=True)
class _LexicalIdentity:
    lexical_path: str
    root_stat: os.stat_result | None
    identity_hash: str
    link_component: str = ""
    failure_reason: str = ""


def _observe_lexical_identity(root: Path) -> _LexicalIdentity:
    absolute = Path(os.path.abspath(os.fspath(root)))
    lexical_path = os.path.normcase(os.fspath(absolute)).replace("\\", "/")
    anchor = Path(absolute.anchor)
    current = anchor
    components: list[dict[str, int | str]] = []
    root_stat: os.stat_result | None = None
    missing = False
    relative_parts = absolute.parts[1:] if absolute.anchor else absolute.parts
    for part in relative_parts:
        current = current / part
        try:
            component_stat = current.lstat()
        except FileNotFoundError:
            missing = True
            break
        except OSError as exc:
            return _LexicalIdentity(
                lexical_path=lexical_path,
                root_stat=None,
                identity_hash="",
                failure_reason=f"exists_failed:{type(exc).__name__}",
            )
        component_path = os.path.normcase(os.fspath(current)).replace("\\", "/")
        components.append(_identity_component(component_path, component_stat))
        if _is_link_or_reparse_point(component_stat):
            return _LexicalIdentity(
                lexical_path=lexical_path,
                root_stat=component_stat if current == absolute else None,
                identity_hash=_identity_hash(lexical_path, components, missing=False),
                link_component=component_path,
            )
        if current == absolute:
            root_stat = component_stat
    if not components:
        try:
            anchor_stat = anchor.lstat()
        except OSError as exc:
            return _LexicalIdentity(
                lexical_path=lexical_path,
                root_stat=None,
                identity_hash="",
                failure_reason=f"exists_failed:{type(exc).__name__}",
            )
        components.append(_identity_component(str(anchor), anchor_stat))
    return _LexicalIdentity(
        lexical_path=lexical_path,
        root_stat=None if missing else root_stat,
        identity_hash=_identity_hash(lexical_path, components, missing=missing),
    )


def _identity_component(path: str, value: os.stat_result) -> dict[str, int | str]:
    device = int(getattr(value, "st_dev", 0) or 0)
    inode = int(getattr(value, "st_ino", 0) or 0)
    if not device and not inode:
        raise OSError("filesystem identity unavailable")
    return {
        "path": os.path.normcase(path).replace("\\", "/"),
        "device": device,
        "inode": inode,
        "mode": int(getattr(value, "st_mode", 0) or 0),
        "file_attributes": int(getattr(value, "st_file_attributes", 0) or 0),
        "reparse_tag": int(getattr(value, "st_reparse_tag", 0) or 0),
    }


def _identity_hash(
    lexical_path: str,
    components: list[dict[str, int | str]],
    *,
    missing: bool,
) -> str:
    payload = {
        "identity_kind": "absent_at_parent" if missing else "root",
        "lexical_path": lexical_path,
        "components": components,
    }
    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


def _parent_writable(root: Path) -> bool:
    parent = root.parent if str(root.parent) else Path(".")
    if not parent.exists():
        return _parent_writable(parent)
    return _dir_writable(parent)


def _dir_writable(path: Path) -> bool:
    try:
        if not path.exists() or not path.is_dir():
            return False
        return os.access(path, os.W_OK)
    except OSError:
        return False


__all__ = ["classify_state_root"]
