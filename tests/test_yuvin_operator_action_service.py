def test_operator_action_error_never_reports_execution_for_validation_failures():
    from yuvin.operator.action_service import action_http_error
    from yuvin.kernel.action_command_service import ActionCommandError

    error = action_http_error(ActionCommandError("stale_action_version", "stale action state_version"))

    assert error.status_code == 409
    assert error.detail["error"] == "stale_action_version"
    assert error.detail["executed"] is False
