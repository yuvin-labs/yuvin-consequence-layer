"""Minimal Consequence Layer command alias."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping, Optional
from urllib.parse import quote, urlencode

import typer

from yuvin.decision.cli import app as decisions_app
from yuvin.app import create_yuvin_app
from yuvin.app_settings import YuvinAppSettings
from yuvin.consequence_passport_operator import secret_free_projection
from yuvin.passport_api import (
    passport_export_api,
    passport_key_status_api,
    passport_request_api,
    passport_status_api,
)
from yuvin.actions import (
    YuvinActionApiError,
    _request_json,
    get_action_api,
    list_actions_api,
    send_action_command_api,
    trusted_action_headers,
)
from yuvin.connectors import require_supported_connector_id
from yuvin.profiles import resolve_sole_profile
from yuvin.profile_migration import profile_status
from yuvin.state_migration import (
    YuvinStateMigrationError,
    export_canonical_state_projection,
    export_legacy_state_root,
    import_canonical_state_export,
)


app = typer.Typer(name="yuvin", help="Consequence Layer")
actions_app = typer.Typer(name="actions", help="Read and command canonical Consequence Layer actions")
proposals_app = typer.Typer(name="proposals", help="Submit and inspect canonical action proposals")
connectors_app = typer.Typer(
    name="connectors",
    help="Validate, compile, and audit Connector Platform v2 definitions",
)
passports_app = typer.Typer(
    name="passports",
    help="Read and request secret-free Consequence Passport v2 artifacts",
)
state_app = typer.Typer(
    name="state",
    help="Export legacy state read-only and import verified canonical action records",
)


@app.callback()
def _callback() -> None:
    """Consequence Layer command group."""


@app.command("profile")
def show_profile(profile_id: Optional[str] = typer.Argument(None)) -> None:
    selected = resolve_sole_profile(profile_id or "")
    _echo_json(
        {
            "schema_version": "yuvin.governance_profile.v1",
            "profile_id": selected,
        }
    )


@app.command("profile-status")
def show_profile_status(
    state_root: str = typer.Option(".yuvin", "--state-root"),
) -> None:
    """Read the installation profile decision inputs without mutating action state."""
    _echo_json(profile_status(Path(state_root)))


def _echo_json(payload: object) -> None:
    typer.echo(json.dumps(payload, indent=2, sort_keys=True))


def _state_cli_error(reason_code: str) -> None:
    _echo_json(
        {
            "schema_version": "yuvin.state_migration_error.v1",
            "executed": False,
            "reason_code": str(reason_code or "state_migration_failed"),
            "secret_values": "<never emitted>",
        }
    )
    raise typer.Exit(3)


@state_app.command("export")
def state_export(
    state_root: Path = typer.Option(..., "--state-root", file_okay=False, dir_okay=True),
    export_root: Path = typer.Option(..., "--export-root", file_okay=False, dir_okay=True),
    command_id: str = typer.Option(..., "--command-id"),
    recipient_public_key_file: Path = typer.Option(
        ...,
        "--recipient-public-key-file",
        file_okay=True,
        dir_okay=False,
    ),
    canonical_projection: bool = typer.Option(
        False,
        "--canonical-projection",
        help="Export only the allowlisted canonical terminal-chain projection.",
    ),
) -> None:
    """Seal a read-only state snapshot for one X25519 recipient."""
    try:
        receipt = (
            export_canonical_state_projection(
                state_root,
                export_root=export_root,
                command_id=command_id,
                recipient_public_key_file=recipient_public_key_file,
            )
            if canonical_projection
            else export_legacy_state_root(
                state_root,
                export_root=export_root,
                command_id=command_id,
                recipient_public_key_file=recipient_public_key_file,
            )
        )
        _echo_json(receipt)
    except YuvinStateMigrationError as exc:
        _state_cli_error(exc.reason_code)
    except Exception:
        _state_cli_error("state_export_failed")


@state_app.command("import")
def state_import(
    export_manifest: Path = typer.Option(
        ...,
        "--export-manifest",
        file_okay=True,
        dir_okay=False,
    ),
    target_state_root: Path = typer.Option(
        ...,
        "--target-state-root",
        file_okay=False,
        dir_okay=True,
    ),
    command_id: str = typer.Option(..., "--command-id"),
    recipient_private_key_file: Path = typer.Option(
        ...,
        "--recipient-private-key-file",
        file_okay=True,
        dir_okay=False,
    ),
) -> None:
    """Create a new governance root from strict terminal canonical v2 records."""
    try:
        receipt = import_canonical_state_export(
            export_manifest,
            target_state_root=target_state_root,
            command_id=command_id,
            recipient_private_key_file=recipient_private_key_file,
        )
        _echo_json(receipt)
        if receipt["rejected_record_count"]:
            raise typer.Exit(3)
    except typer.Exit:
        raise
    except YuvinStateMigrationError as exc:
        _state_cli_error(exc.reason_code)
    except Exception:
        _state_cli_error("state_import_failed")


app.add_typer(state_app, name="state")
app.add_typer(decisions_app, name="decisions")


def _iso_utc(value: datetime) -> str:
    return value.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _connector_cli_command_id(*, command: str, identity: dict[str, object]) -> str:
    from yuvin.kernel.stable_identity import stable_id

    return stable_id(
        "connector_cli_command",
        {
            "command": command,
            "identity": identity,
            "issued_at": _iso_utc(datetime.now(timezone.utc)),
        },
        n=24,
    )


def _connector_error(reason_code: str, *, plain_reason: str = "") -> None:
    _echo_json(
        {
            "schema_version": "yuvin.connector_command_error.v1",
            "executed": False,
            "successful": False,
            "reason_code": reason_code,
            "plain_reason": plain_reason or reason_code,
            "secret_values": "<never emitted>",
        }
    )
    raise typer.Exit(3)


def _settings_from_cli(
    *,
    host: str = "",
    port: int = 0,
    surface_mode: str = "",
    state_root: str = "",
) -> YuvinAppSettings:
    overrides = {}
    if host:
        overrides["host"] = host
    if port:
        overrides["port"] = port
    if surface_mode:
        overrides["surface_mode"] = surface_mode
    if state_root:
        root = Path(state_root)
        overrides["state_root"] = str(root)
        overrides["action_db_path"] = str(root / "action_state.sqlite3")
    return YuvinAppSettings.resolve(overrides)


def _console_url(base_url: str) -> str:
    return f"{str(base_url or '').rstrip('/')}/console"


@app.command("serve")
def serve(
    host: str = typer.Option("", "--host"),
    port: int = typer.Option(0, "--port"),
    surface_mode: str = typer.Option("", "--surface-mode"),
    state_root: str = typer.Option("", "--state-root"),
) -> None:
    """Run the canonical Consequence Layer ASGI app in the foreground."""
    settings = _settings_from_cli(host=host, port=port, surface_mode=surface_mode, state_root=state_root)
    import uvicorn

    uvicorn.run(
        create_yuvin_app(settings=settings),
        host=settings.host,
        port=settings.port,
    )


@app.command("status")
def status(
    base_url: str = typer.Option("", "--base-url"),
    host: str = typer.Option("", "--host"),
    port: int = typer.Option(0, "--port"),
) -> None:
    """Report liveness/readiness and the canonical console URL."""
    selected_base_url = base_url
    if not selected_base_url:
        selected_base_url = _settings_from_cli(host=host, port=port).base_url
    try:
        _echo_json(
            {
                "schema_version": "yuvin.service_status.v1",
                "health": _request_json(
                    "GET",
                    selected_base_url,
                    "/api/health",
                    headers=trusted_action_headers(),
                ),
                "ready": _request_json(
                    "GET",
                    selected_base_url,
                    "/api/ready",
                    headers=trusted_action_headers(),
                ),
                "console_url": _console_url(selected_base_url),
            }
        )
    except YuvinActionApiError as exc:
        _handle_api_error(exc)


@app.command("open")
def open_cmd(
    base_url: str = typer.Option("", "--base-url"),
    host: str = typer.Option("", "--host"),
    port: int = typer.Option(0, "--port"),
    no_browser: bool = typer.Option(False, "--no-browser"),
) -> None:
    """Open the Consequence Layer operator console."""
    selected_base_url = base_url
    if not selected_base_url:
        selected_base_url = _settings_from_cli(host=host, port=port).base_url
    target = _console_url(selected_base_url)
    if not no_browser:
        import webbrowser

        webbrowser.open(target)
    _echo_json({"schema_version": "yuvin.open_console.v1", "console_url": target, "executed": not no_browser})


@app.command("doctor")
def doctor(
    host: str = typer.Option("", "--host"),
    port: int = typer.Option(0, "--port"),
    surface_mode: str = typer.Option("", "--surface-mode"),
    state_root: str = typer.Option("", "--state-root"),
) -> None:
    """Validate settings, console assets, route inventory, and service graph."""
    settings = _settings_from_cli(host=host, port=port, surface_mode=surface_mode, state_root=state_root)
    app_obj = create_yuvin_app(settings=settings)
    console_ok = (settings.console_asset_root / "index.html").is_file()
    inventory = app_obj.state.yuvin_route_inventory
    ownership = app_obj.state.yuvin_container_ownership
    critical = (
        int(inventory["unclassified_route_count"])
        + int(inventory["duplicate_route_count"])
        + int(ownership["duplicate_action_service_graph_count"])
        + (0 if console_ok else 1)
    )
    _echo_json(
        {
            "schema_version": "yuvin.doctor.v1",
            "ok": critical == 0,
            "critical_counter_total": critical,
            "settings": settings.diagnostic_dict(),
            "settings_hash": settings.settings_hash(),
            "console_url": _console_url(settings.base_url),
            "console_build_present": console_ok,
            "route_inventory_hash": inventory["route_inventory_hash"],
            "container_ownership": ownership,
            "secret_values": "<never emitted>",
        }
    )
    if critical:
        raise typer.Exit(3)


def _handle_api_error(exc: YuvinActionApiError) -> None:
    _echo_json(
        {
            "error": "yuvin_action_api_failed",
            "status_code": exc.status_code,
            "payload": exc.payload,
            "executed": False,
        }
    )
    raise typer.Exit(3)


@actions_app.command("list")
def actions_list(
    base_url: str = typer.Option("", "--base-url"),
    tenant: str = typer.Option("", "--tenant"),
    principal: str = typer.Option("", "--principal"),
    roles: str = typer.Option("", "--roles"),
    state: str = typer.Option("", "--state"),
    process_id: str = typer.Option("", "--process-id"),
    limit: int = typer.Option(100, "--limit"),
) -> None:
    try:
        _echo_json(
            list_actions_api(
                base_url=base_url,
                tenant=tenant,
                principal=principal,
                roles=roles,
                state=state,
                process_id=process_id,
                limit=limit,
            )
        )
    except YuvinActionApiError as exc:
        _handle_api_error(exc)


@actions_app.command("show")
def actions_show(
    action_id: str = typer.Argument(...),
    base_url: str = typer.Option("", "--base-url"),
    tenant: str = typer.Option("", "--tenant"),
    principal: str = typer.Option("", "--principal"),
    roles: str = typer.Option("", "--roles"),
) -> None:
    try:
        _echo_json(get_action_api(action_id, base_url=base_url, tenant=tenant, principal=principal, roles=roles))
    except YuvinActionApiError as exc:
        _handle_api_error(exc)


@actions_app.command("command")
def actions_command(
    action_id: str = typer.Argument(...),
    command: str = typer.Argument(...),
    expected_state: str = typer.Option(..., "--expected-state"),
    expected_state_version: int = typer.Option(..., "--expected-state-version"),
    command_id: str = typer.Option(..., "--command-id"),
    base_url: str = typer.Option("", "--base-url"),
    tenant: str = typer.Option("", "--tenant"),
    principal: str = typer.Option("", "--principal"),
    roles: str = typer.Option("", "--roles"),
    note: str = typer.Option("", "--note"),
) -> None:
    try:
        _echo_json(
            send_action_command_api(
                action_id,
                command,
                expected_state=expected_state,
                expected_state_version=expected_state_version,
                command_id=command_id,
                base_url=base_url,
                tenant=tenant,
                principal=principal,
                roles=roles,
                note=note,
            )
        )
    except YuvinActionApiError as exc:
        _handle_api_error(exc)


app.add_typer(actions_app, name="actions")


def _container_from_state_root(state_root: str = ""):
    settings = _settings_from_cli(state_root=state_root)
    from yuvin.service_container import YuvinServiceContainer

    return YuvinServiceContainer.build(settings)


def _passport_cli_error(exc: Exception) -> None:
    _echo_json(
        {
            "error": "consequence_passport_operator_failed",
            "plain_reason": "The Passport operator request was rejected without changing canonical action state.",
            "executed": False,
        }
    )
    raise typer.Exit(3)


@passports_app.command("status")
def passports_status(
    intent_id: str = typer.Option(..., "--intent-id"),
    base_url: str = typer.Option("", "--base-url"),
) -> None:
    """Read one tenant-scoped Passport issuance status without revealing keys."""
    try:
        _echo_json(secret_free_projection(passport_status_api(intent_id, base_url=base_url)))
    except Exception as exc:
        _passport_cli_error(exc)


@passports_app.command("request")
def passports_request(
    action_id: str = typer.Option(..., "--action-id"),
    expected_state_version: int = typer.Option(..., "--expected-state-version"),
    command_id: str = typer.Option(..., "--command-id"),
    base_url: str = typer.Option("", "--base-url"),
) -> None:
    """Queue a Passport only from action/version/command selectors."""
    try:
        _echo_json(secret_free_projection(passport_request_api(
            action_id=action_id, expected_state_version=expected_state_version,
            command_id=command_id, base_url=base_url,
        )))
    except Exception as exc:
        _passport_cli_error(exc)


@passports_app.command("export")
def passports_export(
    intent_id: str = typer.Option(..., "--intent-id"),
    base_url: str = typer.Option("", "--base-url"),
) -> None:
    """Emit one immutable Passport envelope; no key material is included."""
    try:
        _echo_json(secret_free_projection(passport_export_api(intent_id, base_url=base_url)))
    except Exception as exc:
        _passport_cli_error(exc)


@passports_app.command("key-status")
def passports_key_status(
    base_url: str = typer.Option("", "--base-url"),
) -> None:
    """Inspect bounded trust status; this never prints raw key material."""
    try:
        _echo_json(secret_free_projection(passport_key_status_api(base_url=base_url)))
    except Exception as exc:
        _passport_cli_error(exc)


app.add_typer(passports_app, name="passports")


def _local_proposal_principal():
    from yuvin.kernel.action_command_contracts import TrustedActionPrincipal

    return TrustedActionPrincipal(
        tenant_id="default",
        principal_id="local:proposal-cli",
        roles=("proposal_submitter",),
        display_name="Local proposal CLI",
    )


@proposals_app.command("validate")
def proposals_validate(
    connector: str = typer.Option(..., "--connector"),
    action_type: str = typer.Option(..., "--action-type"),
    state_root: str = typer.Option("", "--state-root"),
) -> None:
    """Resolve the connector-bound action contract used by canonical proposal intake."""
    try:
        connector = require_supported_connector_id(connector)
        container = _container_from_state_root(state_root)
        snapshot = container.connector_contract_registry.resolve(connector, action_type)
        _echo_json({"schema_version": "yuvin.proposal_contract_validation.v1", "valid": True, "contract": snapshot.to_dict()})
    except Exception as exc:
        _echo_json({"error": "proposal_contract_validation_failed", "plain_reason": str(exc), "executed": False})
        raise typer.Exit(3)


@proposals_app.command("submit")
def proposals_submit(
    file: Path = typer.Option(..., "--file", exists=True, readable=True),
    state_root: str = typer.Option("", "--state-root"),
) -> None:
    """Submit an untrusted provider candidate into the local canonical proposal intake."""
    try:
        from yuvin.kernel.action_proposal_intake_contracts import decode_untrusted_candidate_json

        payload = decode_untrusted_candidate_json(file.read_bytes())
        container = _container_from_state_root(state_root)
        result = container.canonical_action_flow_service.accept_proposal(
            payload,
            principal=_local_proposal_principal(),
        )
        _echo_json(result.to_dict())
    except Exception as exc:
        _echo_json({"error": "proposal_submit_failed", "plain_reason": str(exc), "executed": False})
        raise typer.Exit(3)


@proposals_app.command("show")
def proposals_show(
    proposal_id: str = typer.Argument(...),
    state_root: str = typer.Option("", "--state-root"),
) -> None:
    """Show a canonical proposal envelope from the local action database."""
    try:
        container = _container_from_state_root(state_root)
        principal = _local_proposal_principal()
        _echo_json(container.proposal_intake_service.query(proposal_id, tenant_id=principal.tenant_id).to_dict())
    except Exception as exc:
        _echo_json({"error": "proposal_show_failed", "plain_reason": str(exc), "executed": False})
        raise typer.Exit(3)


app.add_typer(proposals_app, name="proposals")


@connectors_app.command("validate")
def connectors_validate(
    file: Path = typer.Option(..., "--file", exists=True, readable=True),
) -> None:
    """Strictly decode a ConnectorDefinitionV2 without activating it."""
    try:
        from yuvin.kernel.connector_definition_v2 import (
            load_connector_definition,
        )

        definition = load_connector_definition(file)
        require_supported_connector_id(definition.connector_id)
        _echo_json(
            {
                "schema_version": "yuvin.connector_definition_validation.v1",
                "valid": True,
                "connector_id": definition.connector_id,
                "connector_release_id": definition.connector_release_id,
                "action_ids": [action.id for action in definition.actions],
                "secret_values": "<never emitted>",
            }
        )
    except Exception as exc:
        _echo_json(
            {
                "schema_version": "yuvin.connector_definition_validation.v1",
                "valid": False,
                "error": type(exc).__name__,
                "plain_reason": str(exc),
                "secret_values": "<never emitted>",
            }
        )
        raise typer.Exit(3)


def _action_pack_cli_error(reason_code: str) -> None:
    _echo_json(
        {
            "schema_version": "yuvin.action_pack_init_receipt.v1",
            "initialized": False,
            "executed": False,
            "reason_code": reason_code,
            "secret_values": "<never emitted>",
        }
    )
    raise typer.Exit(3)


@connectors_app.command("starters")
def connectors_starters() -> None:
    """List packaged, non-activating Action Pack templates."""
    from yuvin.kernel.action_pack_starters import (
        available_action_pack_starters,
    )

    starters = available_action_pack_starters()
    _echo_json(
        {
            "schema_version": "yuvin.action_pack_starter_catalog.v1",
            "starter_ids": [starter.starter_id for starter in starters],
            "starters": [starter.to_dict() for starter in starters],
            "executed": False,
            "plain_reason": (
                "Templates are compiler inputs only; a qualified runtime binding "
                "is required before any provider call."
            ),
        }
    )


@connectors_app.command("init")
def connectors_init(
    starter_id: str = typer.Argument(...),
    output: Path = typer.Option(
        Path("yuvin-action-packs"),
        "--output",
        file_okay=False,
        dir_okay=True,
        writable=True,
    ),
) -> None:
    """Generate one known Action Pack without credentials or activation."""
    from yuvin.kernel.action_pack_starters import (
        load_action_pack_starter,
    )

    try:
        starter = load_action_pack_starter(starter_id)
    except ValueError as exc:
        _action_pack_cli_error(str(exc))

    root = output.expanduser().resolve()
    destination = (root / f"{starter.starter_id}.yaml").resolve()
    try:
        destination.relative_to(root)
    except ValueError:
        _action_pack_cli_error("action_pack_starter.destination_outside_output")

    try:
        root.mkdir(parents=True, exist_ok=True)
        with destination.open("x", encoding="utf-8", newline="\n") as stream:
            stream.write(starter.render())
    except FileExistsError:
        _action_pack_cli_error("action_pack_starter.destination_exists")
    except OSError:
        _action_pack_cli_error("action_pack_starter.destination_unwritable")

    _echo_json(
        {
            "schema_version": "yuvin.action_pack_init_receipt.v1",
            "starter_id": starter.starter_id,
            "filename": destination.name,
            "content_hash": starter.content_hash,
            "initialized": True,
            "executed": False,
            "next_safe_step": (
                "Validate and compile the Action Pack; a qualified runtime binding "
                "is required before any provider call."
            ),
        }
    )


@connectors_app.command("compile")
def connectors_compile(
    file: Path = typer.Option(..., "--file", exists=True, readable=True),
    tenant: str = typer.Option(..., "--tenant"),
    environment: str = typer.Option(..., "--environment"),
    output: Path = typer.Option(..., "--output"),
    effective_from: str = typer.Option("", "--effective-from"),
    expires_at: str = typer.Option("", "--expires-at"),
) -> None:
    """Compile a definition to immutable shadow artifacts; never activates it."""
    try:
        from yuvin.kernel.action_proposal_intake_contracts import (
            canonical_json,
        )
        from yuvin.kernel.connector_definition_v2 import (
            compile_connector_definition,
        )

        now = datetime.now(timezone.utc).replace(microsecond=0)
        compiled = compile_connector_definition(
            file,
            tenant_id=tenant,
            environment_id=environment,
            effective_from=effective_from
            or now.isoformat().replace("+00:00", "Z"),
            expires_at=expires_at
            or (now + timedelta(days=365)).isoformat().replace("+00:00", "Z"),
        )
        require_supported_connector_id(compiled.definition.connector_id)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(canonical_json(compiled.to_dict()) + "\n", encoding="utf-8")
        _echo_json(
            {
                "schema_version": "yuvin.connector_compile_receipt.v1",
                "compiled": True,
                "activated": False,
                "connector_id": compiled.definition.connector_id,
                "definition_hash": compiled.definition_hash,
                "package_hash": compiled.package_hash,
                "bundle_hash": compiled.bundle.content_hash,
                "output": str(output),
                "secret_values": "<never emitted>",
            }
        )
    except Exception as exc:
        _echo_json(
            {
                "schema_version": "yuvin.connector_compile_receipt.v1",
                "compiled": False,
                "activated": False,
                "error": type(exc).__name__,
                "plain_reason": str(exc),
                "secret_values": "<never emitted>",
            }
        )
        raise typer.Exit(3)


def _connector_candidate_environment(candidate: Mapping[str, Any]) -> str:
    return str(candidate.get("environment_id") or candidate.get("environment") or "development").strip()


def _load_compiled_connector_bundle(file: Path) -> dict[str, Any]:
    payload = json.loads(file.read_text(encoding="utf-8"))
    candidate = payload.get("bundle") if isinstance(payload, Mapping) else None
    if not isinstance(candidate, Mapping):
        candidate = payload
    if not isinstance(candidate, Mapping):
        raise ValueError("connector_bundle_candidate_required")
    require_supported_connector_id(str(candidate.get("connector_id") or ""))
    _reject_embedded_credential_values(candidate)
    return dict(candidate)


def _reject_embedded_credential_values(payload: Any) -> None:
    credential_keys = {
        "access_token",
        "api_key",
        "authorization",
        "bearer",
        "client_secret",
        "password",
        "private_key",
        "refresh_token",
        "secret",
        "secret_value",
        "token",
    }
    if isinstance(payload, Mapping):
        for key, value in payload.items():
            normalized = str(key or "").strip().lower()
            if normalized in credential_keys:
                raise ValueError("connector_embedded_credential_forbidden")
            _reject_embedded_credential_values(value)
    elif isinstance(payload, list):
        for item in payload:
            _reject_embedded_credential_values(item)


def _parse_secret_ref(value: str, *, tenant_id: str, connection_id: str) -> dict[str, str]:
    text = str(value or "").strip()
    if not text:
        raise ValueError("connector_secret_ref_required")
    lowered = text.lower()
    if lowered.startswith(("sk_", "rk_", "ghp_", "github_pat_", "xoxb-", "xoxp-")):
        raise ValueError("connector_secret_ref_not_reference")
    if text.lstrip().startswith("{"):
        payload = json.loads(text)
        if not isinstance(payload, Mapping):
            raise ValueError("connector_secret_ref_invalid")
        provider = str(payload.get("provider") or "").strip()
        name = str(payload.get("name") or "").strip()
        version = str(payload.get("version") or "").strip()
    else:
        delimiter = "/" if "/" in text else ":"
        parts = [part.strip() for part in text.split(delimiter) if part.strip()]
        if len(parts) != 3:
            raise ValueError("connector_secret_ref_not_reference")
        provider, name, version = parts
    if not provider or not name or not version:
        raise ValueError("connector_secret_ref_invalid")
    if not name.endswith("_ref"):
        raise ValueError("connector_secret_ref_not_reference")
    return {
        "provider": provider,
        "name": name,
        "version": version,
    }


def _connector_defaults(connector_id: str) -> dict[str, Any]:
    connector = require_supported_connector_id(connector_id)
    if connector == "github":
        return {
            "connector_release_id": "github@2026-07",
            "auth_scheme_id": "github_app_installation",
            "required_scopes": ("issues:write", "metadata:read"),
        }
    if connector == "stripe":
        return {
            "connector_release_id": "stripe@2026-07",
            "auth_scheme_id": "stripe_test_api_key",
            "required_scopes": ("refunds:write", "payment_intents:read"),
        }
    raise AssertionError("supported connector defaults are incomplete")


def _connector_product_control_command_api(
    *,
    record_type: str,
    command: str,
    candidate: dict[str, Any],
    base_url: str,
    tenant: str,
    principal: str,
    roles: str,
    command_id: str,
    dependency_hashes: Mapping[str, str],
) -> dict[str, Any]:
    environment = _connector_candidate_environment(candidate)
    headers = trusted_action_headers(
        tenant=tenant,
        principal=principal,
        roles=roles,
        idempotency_key=command_id,
    )
    _request_json("GET", base_url, "/api/v2/whoami", headers=headers)
    body: dict[str, Any] = {"candidate": candidate}
    if dependency_hashes:
        body["dependency_hashes"] = dict(dependency_hashes)
    descriptor_response = _request_json(
        "POST",
        base_url,
        f"/api/v2/product-control/{quote(record_type, safe='')}/commands/{quote(command, safe='')}/descriptor",
        headers=headers,
        body=body,
    )
    descriptor = dict(descriptor_response["data"]["command_descriptor"])
    submitted = _request_json(
        "POST",
        base_url,
        f"/api/v2/product-control/{quote(record_type, safe='')}/commands/{quote(command, safe='')}",
        headers=headers,
        body={**body, "command_descriptor": descriptor},
    )
    status = {}
    status_path = (
        f"/api/v2/product-control/commands/{quote(str(descriptor['idempotency_key']), safe='')}"
        f"?{urlencode({'environment': environment})}"
    )
    try:
        status = _request_json("GET", base_url, status_path, headers=headers)
    except YuvinActionApiError:
        status = {}
    return _connector_product_control_receipt(
        record_type=record_type,
        command=command,
        candidate=candidate,
        descriptor_response=descriptor_response,
        submitted=submitted,
        status=status,
    )


def _connector_product_control_receipt(
    *,
    record_type: str,
    command: str,
    candidate: Mapping[str, Any],
    descriptor_response: Mapping[str, Any],
    submitted: Mapping[str, Any],
    status: Mapping[str, Any],
) -> dict[str, Any]:
    submission_data = dict(submitted.get("data") or {})
    result = dict(
        submission_data.get("product_control_command_result")
        or submission_data.get("product_control_result")
        or {}
    )
    status_data = dict(status.get("data") or {})
    command_status = dict(status_data.get("command") or {})
    canonical_state = str(
        result.get("canonical_action_state")
        or command_status.get("canonical_action_state")
        or result.get("status")
        or command_status.get("status")
        or "submitted"
    )
    successful = canonical_state == "VERIFIED" or (
        str(result.get("status") or "").lower() == "verified"
        and bool(result.get("source_readback_verified"))
    )
    if successful:
        reason_code = "product_control_command_verified"
        next_step = "No action required; the governed configuration reached VERIFIED."
    elif canonical_state == "PENDING_APPROVAL":
        reason_code = "product_control_command_pending_approval"
        next_step = "Approve the governed configuration meta-action, then replay this command ID to resume."
    elif canonical_state in {"AUTHORIZED", "RESERVED", "READBACK_PENDING"}:
        reason_code = "product_control_command_resume_required"
        next_step = "Replay this command ID after the canonical meta-action worker resumes."
    else:
        reason_code = "product_control_command_submitted"
        next_step = "Check the command status path before relying on this configuration."
    descriptor = dict((descriptor_response.get("data") or {}).get("command_descriptor") or {})
    return {
        "schema_version": "yuvin.connector_activation_command_receipt.v1",
        "record_type": record_type,
        "record_id": descriptor.get("record_id") or candidate.get("connector_id") or candidate.get("connection_id"),
        "command": command,
        "environment": descriptor.get("environment") or _connector_candidate_environment(candidate),
        "idempotency_key": descriptor.get("idempotency_key") or "",
        "candidate_hash": descriptor.get("candidate_hash") or result.get("candidate_hash") or "",
        "compiled_content_hash": result.get("compiled_content_hash") or descriptor.get("compiled_content_hash") or "",
        "canonical_action_state": canonical_state,
        "successful": successful,
        "reason_code": reason_code,
        "next_safe_step": next_step,
        "command_status_path": (descriptor_response.get("data") or {}).get("command_status_path") or "",
        "writer": submission_data.get("writer") or result.get("writer") or "",
        "canonical_action_state_mutated": bool(
            submission_data.get("canonical_action_state_mutated")
            or result.get("canonical_action_state_mutated")
        ),
        "secret_values": "<never emitted>",
    }


def _connector_qualification_campaign_api(
    *,
    connector_id: str,
    action_type: str,
    connection_id: str,
    environment: str,
    resource: str,
    campaign_id: str,
    max_effect_count: int,
    cleanup_policy: str,
    qualification_evidence: Mapping[str, Any] | None,
    base_url: str,
    tenant: str,
    principal: str,
    roles: str,
) -> dict[str, Any]:
    connector_id = require_supported_connector_id(connector_id)
    headers = trusted_action_headers(tenant=tenant, principal=principal, roles=roles)
    body = {
        "connector_id": connector_id,
        "action_type": action_type,
        "connection_id": connection_id,
        "environment": environment,
        "resource": resource,
        "campaign_id": campaign_id,
        "max_effect_count": int(max_effect_count),
        "cleanup_policy": cleanup_policy,
        "confirm_external_effects": True,
    }
    if qualification_evidence is not None:
        body["qualification_evidence"] = dict(qualification_evidence)
    try:
        return _request_json(
            "POST",
            base_url,
            (
                f"/api/v2/connectors/{quote(connector_id, safe='')}/actions/"
                f"{quote(action_type, safe='')}/qualification-campaigns"
            ),
            headers=headers,
            body=body,
        )
    except YuvinActionApiError as exc:
        if exc.status_code in {404, 405, 501}:
            return {
                "schema_version": "yuvin.connector_qualification_command_receipt.v1",
                "qualification_started": False,
                "successful": False,
                "reason_code": "selected_action_qualification_runner_unavailable",
                "next_safe_step": "Implement and configure the selected-action qualification runner before running this campaign.",
                "api_error": exc.payload,
                "secret_values": "<never emitted>",
            }
        raise


def _connector_status_api(
    *,
    connector_id: str,
    action_type: str,
    environment: str,
    base_url: str,
    tenant: str,
    principal: str,
    roles: str,
) -> dict[str, Any]:
    connector_id = require_supported_connector_id(connector_id)
    headers = trusted_action_headers(tenant=tenant, principal=principal, roles=roles)
    selected_environment = str(environment or "development").strip()
    readiness_payload = _request_json(
        "GET",
        base_url,
        f"/api/v2/readiness?{urlencode({'environment': selected_environment})}",
        headers=headers,
    )
    connector_payload = _request_json(
        "GET",
        base_url,
        f"/api/v2/connectors/{quote(connector_id, safe='')}?{urlencode({'environment': selected_environment})}",
        headers=headers,
    )
    workers_payload = _request_json(
        "GET",
        base_url,
        f"/api/v2/workers?{urlencode({'environment': selected_environment})}",
        headers=headers,
    )
    readiness = dict((readiness_payload.get("data") or {}).get("readiness") or {})
    connector_data = dict(connector_payload.get("data") or {})
    workers = dict(workers_payload.get("data") or {})
    runtime_rows = [
        dict(row)
        for row in readiness.get("action_pack_runtime_readiness") or ()
        if isinstance(row, Mapping)
        and str(row.get("connector_id") or "") == connector_id
        and str(row.get("action_type") or "") == action_type
    ]
    runtime_row = runtime_rows[0] if runtime_rows else {}
    qualified = [
        dict(row)
        for row in readiness.get("qualified_connector_actions") or ()
        if isinstance(row, Mapping)
        and str(row.get("connector_id") or "") == connector_id
        and str(row.get("action_type") or "") == action_type
    ]
    runnable = [
        dict(row)
        for row in readiness.get("runnable_qualified_connector_actions") or ()
        if isinstance(row, Mapping)
        and str(row.get("connector_id") or "") == connector_id
        and str(row.get("action_type") or "") == action_type
    ]
    scopes = {
        str(row.get("scope_id")): bool(row.get("ready"))
        for row in readiness.get("scope_readiness") or ()
        if isinstance(row, Mapping)
    }
    active_bundle = connector_data.get("active_connector_bundle")
    reason_codes = list(runtime_row.get("reason_codes") or [])
    installed_bundle = bool(active_bundle)
    connection_ready = bool(runtime_row.get("connection_binding_hash")) and not any(
        "runtime_connection_" in code for code in reason_codes
    )
    qualification_active = bool(qualified)
    runtime_factory_present = bool(runtime_row) and "action_pack.runtime_factory_unavailable" not in reason_codes
    runtime_binding_ready = bool(runtime_row.get("ready")) or bool(runnable)
    worker_healthy = not bool(workers.get("missing_workers"))
    bounded_pilot_ready = bool(scopes.get("BOUNDED_PILOT_READY"))
    if not installed_bundle:
        next_step = f"Install the compiled {connector_id} Action Pack."
    elif not connection_ready:
        next_step = f"Bind and approve a ready {connector_id} connection."
    elif not qualification_active:
        next_step = f"Run external sandbox qualification for {connector_id}/{action_type}."
    elif not runtime_binding_ready:
        next_step = "Resolve runtime factory/readiness blockers before dispatch."
    elif not worker_healthy:
        next_step = "Start or repair required Consequence Layer workers before a pilot."
    else:
        next_step = "The selected action is ready for the bounded sandbox workflow."
    return {
        "schema_version": "yuvin.connector_action_pack_status.v1",
        "connector_id": connector_id,
        "action_type": action_type,
        "environment": selected_environment,
        "installed_bundle": installed_bundle,
        "connection_ready": connection_ready,
        "qualification_active": qualification_active,
        "runtime_factory_present": runtime_factory_present,
        "runtime_binding_ready": runtime_binding_ready,
        "worker_healthy": worker_healthy,
        "bounded_pilot_ready": bounded_pilot_ready,
        "enterprise_release_qualified": False,
        "successful": bounded_pilot_ready,
        "reason_codes": reason_codes,
        "runtime_readiness": runtime_row,
        "qualified_action": qualified[0] if qualified else {},
        "active_bundle_hash": str(dict(active_bundle or {}).get("content_hash") or ""),
        "next_safe_step": next_step,
        "secret_values": "<never emitted>",
    }


@connectors_app.command("install")
def connectors_install(
    file: Path = typer.Option(..., "--file", exists=True, readable=True),
    base_url: str = typer.Option("", "--base-url"),
    tenant: str = typer.Option("", "--tenant"),
    principal: str = typer.Option("", "--principal"),
    roles: str = typer.Option("connector_admin,operator_command", "--roles"),
    command_id: str = typer.Option("", "--command-id"),
) -> None:
    """Submit a compiled ConnectorBundleV1 for governed activation through API v2."""
    try:
        candidate = _load_compiled_connector_bundle(file)
        command = command_id or _connector_cli_command_id(
            command="install",
            identity={
                "connector_id": candidate.get("connector_id"),
                "tenant_id": candidate.get("tenant_id"),
                "environment_id": candidate.get("environment_id"),
                "content_hash": candidate.get("content_hash"),
            },
        )
        _echo_json(
            _connector_product_control_command_api(
                record_type="connector_bundle",
                command="activate",
                candidate=candidate,
                base_url=base_url,
                tenant=tenant,
                principal=principal,
                roles=roles,
                command_id=command,
                dependency_hashes={},
            )
        )
    except YuvinActionApiError as exc:
        _handle_api_error(exc)
    except Exception as exc:
        _connector_error(type(exc).__name__, plain_reason=str(exc))


@connectors_app.command("bind")
def connectors_bind(
    connector: str = typer.Option(..., "--connector"),
    connection: str = typer.Option(..., "--connection"),
    secret_ref: list[str] = typer.Option(..., "--secret-ref"),
    resource: list[str] = typer.Option(..., "--resource"),
    environment: str = typer.Option("sandbox", "--environment"),
    tenant: str = typer.Option("", "--tenant"),
    connector_release: str = typer.Option("", "--connector-release"),
    auth_scheme: str = typer.Option("", "--auth-scheme"),
    scope: list[str] = typer.Option(None, "--scope"),
    identity_json: str = typer.Option("", "--identity-json"),
    created_at: str = typer.Option("", "--created-at"),
    expires_at: str = typer.Option("", "--expires-at"),
    base_url: str = typer.Option("", "--base-url"),
    principal: str = typer.Option("", "--principal"),
    roles: str = typer.Option("connector_admin,operator_command", "--roles"),
    command_id: str = typer.Option("", "--command-id"),
) -> None:
    """Submit a secret-reference-only connection binding through API v2."""
    tenant_id = str(tenant or "").strip() or "default"
    connector_id = str(connector or "").strip()
    connection_id = str(connection or "").strip()
    try:
        defaults = _connector_defaults(connector_id)
        now = datetime.now(timezone.utc)
        identity = json.loads(identity_json) if identity_json else {
            "connector_id": connector_id,
            "connection_id": connection_id,
            "resource_scope_hash": _connector_cli_command_id(
                command="resource-scope",
                identity={"resources": list(resource)},
            ),
            "operator_attested": "true",
        }
        if not isinstance(identity, Mapping):
            raise ValueError("connector_identity_mapping_required")
        candidate = {
            "schema_version": "yuvin.connector_connection_candidate.v1",
            "tenant_id": tenant_id,
            "environment_id": str(environment or "sandbox").strip(),
            "connector_id": connector_id,
            "connector_release_id": str(connector_release or defaults["connector_release_id"]),
            "connection_id": connection_id,
            "auth_scheme_id": str(auth_scheme or defaults["auth_scheme_id"]),
            "secret_refs": [
                _parse_secret_ref(item, tenant_id=tenant_id, connection_id=connection_id)
                for item in secret_ref
            ],
            "discovered_identity": {str(key): str(value) for key, value in identity.items()},
            "granted_scopes": list(scope or defaults["required_scopes"]),
            "required_scopes": list(scope or defaults["required_scopes"]),
            "allowed_resources": [str(item).strip() for item in resource if str(item).strip()],
            "created_at": created_at or _iso_utc(now),
            "expires_at": expires_at or _iso_utc(now + timedelta(days=365)),
        }
        _reject_embedded_credential_values(candidate)
        command = command_id or _connector_cli_command_id(
            command="bind",
            identity={
                "connector_id": connector_id,
                "connection_id": connection_id,
                "environment": environment,
                "resources": list(resource),
            },
        )
        _echo_json(
            _connector_product_control_command_api(
                record_type="connector_connection",
                command="activate",
                candidate=candidate,
                base_url=base_url,
                tenant=tenant_id,
                principal=principal,
                roles=roles,
                command_id=command,
                dependency_hashes={},
            )
        )
    except YuvinActionApiError as exc:
        _handle_api_error(exc)
    except Exception as exc:
        reason = str(exc) if str(exc).startswith("connector_") else type(exc).__name__
        _connector_error(reason, plain_reason=str(exc))


@connectors_app.command("qualify")
def connectors_qualify(
    connector: str = typer.Option(..., "--connector"),
    action: str = typer.Option(..., "--action"),
    connection: str = typer.Option(..., "--connection"),
    environment: str = typer.Option("sandbox", "--environment"),
    resource: str = typer.Option(..., "--resource"),
    campaign_id: str = typer.Option(..., "--campaign-id"),
    max_effect_count: int = typer.Option(1, "--max-effect-count"),
    cleanup_policy: str = typer.Option("manual_cleanup_required", "--cleanup-policy"),
    confirm_external_effects: bool = typer.Option(False, "--confirm-external-effects"),
    evidence_file: Optional[Path] = typer.Option(
        None,
        "--evidence-file",
        exists=True,
        readable=True,
        file_okay=True,
        dir_okay=False,
    ),
    base_url: str = typer.Option("", "--base-url"),
    tenant: str = typer.Option("", "--tenant"),
    principal: str = typer.Option("", "--principal"),
    roles: str = typer.Option("connector_admin,operator_command", "--roles"),
) -> None:
    """Start a bounded selected-action qualification campaign when the deployment supports it."""
    selected_environment = str(environment or "").strip().lower()
    if not confirm_external_effects:
        _connector_error(
            "external_effect_confirmation_required",
            plain_reason="Qualification may create sandbox provider effects; pass --confirm-external-effects explicitly.",
        )
    if selected_environment not in {"sandbox", "test", "testing"}:
        _connector_error(
            "external_qualification_sandbox_required",
            plain_reason="Selected-action qualification may run only against sandbox/test environments.",
        )
    if int(max_effect_count) <= 0 or int(max_effect_count) > 10:
        _connector_error(
            "external_qualification_effect_bound_invalid",
            plain_reason="Set --max-effect-count between 1 and 10 for a bounded campaign.",
        )
    try:
        qualification_evidence = None
        if evidence_file is not None:
            qualification_evidence = json.loads(
                evidence_file.read_text(encoding="utf-8")
            )
            if not isinstance(qualification_evidence, Mapping):
                _connector_error(
                    "qualification_evidence_file_mapping_required",
                    plain_reason="--evidence-file must contain a JSON object.",
                )
        _echo_json(
            _connector_qualification_campaign_api(
                connector_id=str(connector or "").strip(),
                action_type=str(action or "").strip(),
                connection_id=str(connection or "").strip(),
                environment=selected_environment,
                resource=str(resource or "").strip(),
                campaign_id=str(campaign_id or "").strip(),
                max_effect_count=int(max_effect_count),
                cleanup_policy=str(cleanup_policy or "").strip(),
                qualification_evidence=qualification_evidence,
                base_url=base_url,
                tenant=tenant,
                principal=principal,
                roles=roles,
            )
        )
    except YuvinActionApiError as exc:
        _handle_api_error(exc)


@connectors_app.command("status")
def connectors_status(
    connector: str = typer.Option(..., "--connector"),
    action: str = typer.Option(..., "--action"),
    environment: str = typer.Option("sandbox", "--environment"),
    base_url: str = typer.Option("", "--base-url"),
    tenant: str = typer.Option("", "--tenant"),
    principal: str = typer.Option("", "--principal"),
    roles: str = typer.Option("viewer,connector_admin,operator_command", "--roles"),
) -> None:
    """Read the bounded Action Pack readiness join for one connector/action."""
    try:
        _echo_json(
            _connector_status_api(
                connector_id=str(connector or "").strip(),
                action_type=str(action or "").strip(),
                environment=str(environment or "").strip(),
                base_url=base_url,
                tenant=tenant,
                principal=principal,
                roles=roles,
            )
        )
    except YuvinActionApiError as exc:
        _handle_api_error(exc)


@connectors_app.command("inventory")
def connectors_inventory(
    repo_root: Path = typer.Option(Path("."), "--repo-root"),
) -> None:
    """Audit classified connector paths and direct outbound-call drift."""
    try:
        from yuvin.kernel.connector_path_inventory import (
            discover_external_call_paths,
            load_connector_path_inventory,
            scan_unclassified_external_call_paths,
        )

        inventory = load_connector_path_inventory(repo_root)
        unclassified = scan_unclassified_external_call_paths(
            repo_root, inventory=inventory
        )
        _echo_json(
            {
                "schema_version": "yuvin.connector_inventory_audit.v1",
                "record_count": len(inventory.records),
                "external_call_path_count": len(
                    discover_external_call_paths(repo_root)
                ),
                "unclassified_external_call_paths": list(unclassified),
                "critical_counter_total": len(unclassified),
            }
        )
        if unclassified:
            raise typer.Exit(3)
    except typer.Exit:
        raise
    except Exception as exc:
        _echo_json(
            {
                "schema_version": "yuvin.connector_inventory_audit.v1",
                "error": type(exc).__name__,
                "plain_reason": str(exc),
                "critical_counter_total": 1,
            }
        )
        raise typer.Exit(3)


app.add_typer(connectors_app, name="connectors")


def main() -> None:
    app()


__all__ = ["app", "main"]
