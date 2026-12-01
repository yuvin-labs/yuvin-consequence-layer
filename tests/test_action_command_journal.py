import pytest


def test_command_journal_replays_identical_command_and_rejects_conflict():
    from yuvin.kernel.action_command_journal import InMemoryActionCommandJournal

    journal = InMemoryActionCommandJournal()
    first = journal.record(
        tenant_id="tenant-1",
        command_id="cmd-1",
        fingerprint="fingerprint-a",
        result={"status": "accepted"},
    )
    replay = journal.record(
        tenant_id="tenant-1",
        command_id="cmd-1",
        fingerprint="fingerprint-a",
        result={"status": "ignored"},
    )

    assert replay == first
    assert replay.result["status"] == "accepted"
    with pytest.raises(ValueError, match="conflicting command_id"):
        journal.record(
            tenant_id="tenant-1",
            command_id="cmd-1",
            fingerprint="fingerprint-b",
            result={"status": "accepted"},
        )

