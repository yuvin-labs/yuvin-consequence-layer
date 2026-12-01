"""Packaged, non-activating Action Pack starters for Yuvin developers."""
from __future__ import annotations

from dataclasses import dataclass
from importlib.resources import files

from yuvin.kernel.action_proposal_intake_contracts import sha256_payload


ACTION_PACK_STARTER_SCHEMA_VERSION = "yuvin.action_pack_starter.v1"
_TEMPLATE_PACKAGE = "yuvin.kernel.action_packs.templates"


@dataclass(frozen=True)
class ActionPackStarterV1:
    """One packaged strict connector-definition template.

    A starter is deliberately not a connection, credential, runtime binding,
    or activation record. Its rendered value is only compiler input.
    """

    starter_id: str
    display_name: str
    summary: str
    template_name: str
    schema_version: str = ACTION_PACK_STARTER_SCHEMA_VERSION

    def render(self) -> str:
        text = files(_TEMPLATE_PACKAGE).joinpath(self.template_name).read_text(
            encoding="utf-8"
        )
        if not text.strip():
            raise ValueError("action_pack_starter.template_empty")
        return text

    @property
    def content_hash(self) -> str:
        return sha256_payload({"starter_id": self.starter_id, "template": self.render()})

    def to_dict(self) -> dict[str, str]:
        return {
            "schema_version": self.schema_version,
            "starter_id": self.starter_id,
            "display_name": self.display_name,
            "summary": self.summary,
            "content_hash": self.content_hash,
        }


_STARTERS = (
    ActionPackStarterV1(
        starter_id="github-issue",
        display_name="GitHub issue",
        summary="One approval-gated GitHub issue action with source readback.",
        template_name="github-issue.yaml",
    ),
)


def available_action_pack_starters() -> tuple[ActionPackStarterV1, ...]:
    """Return the intentionally small starter catalog in stable order."""

    return _STARTERS


def load_action_pack_starter(starter_id: str) -> ActionPackStarterV1:
    """Resolve one known starter without accepting paths or remote sources."""

    requested = str(starter_id or "").strip()
    for starter in _STARTERS:
        if starter.starter_id == requested:
            return starter
    raise ValueError("action_pack_starter.unknown_starter")


__all__ = [
    "ACTION_PACK_STARTER_SCHEMA_VERSION",
    "ActionPackStarterV1",
    "available_action_pack_starters",
    "load_action_pack_starter",
]
