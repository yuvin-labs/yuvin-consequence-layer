def test_console_route_inventory_freezes_read_command_and_service_owners():
    from yuvin.operator.routes import build_operator_route_inventory

    manifest = build_operator_route_inventory()
    routes = manifest["routes"]
    by_path = {row["path"]: row for row in routes}

    assert manifest["schema_version"] == "yuvin.operator_route_inventory.v1"
    assert manifest["unknown_route_count"] == 0
    assert manifest["read_route_count"] > 0
    assert manifest["command_route_count"] > 0
    assert by_path["/api/v2/action-cases"]["route_kind"] == "read"
    assert by_path["/api/v2/intervention-cases"]["route_kind"] == "read"
    assert by_path["/api/v1/actions/{action_id}/approve"]["route_kind"] == "command"
    assert by_path["/api/v1/actions/{action_id}/approve"]["service_owner"] == "canonical_action_command_service"
    assert all(row["service_owner"] for row in routes)


def test_console_route_inventory_script_emits_manifest(capsys):
    from scripts.build_yuvin_console_route_inventory import main

    assert main([]) == 0
    output = capsys.readouterr().out

    assert '"schema_version": "yuvin.operator_route_inventory.v1"' in output
    assert '"/api/v2/action-cases"' in output
