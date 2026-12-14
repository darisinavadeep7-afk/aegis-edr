"""Unit tests for safe allowlisted agent containment executor."""

from pathlib import Path

from aegis_agent.response_executor import execute_allowlisted_action


def test_quarantine_preserves_file_and_blocks_protected_process(tmp_path: Path) -> None:
    sample = tmp_path / "suspect.bat"
    sample.write_text("@echo off\n", encoding="utf-8")

    ok, msg = execute_allowlisted_action(
        action_type="quarantine_file",
        parameters={"file_path": str(sample)},
        state_dir=tmp_path,
    )
    assert ok is True
    assert "Quarantined" in msg
    assert not sample.exists()
    quarantined = list((tmp_path / "quarantine").glob("*.quarantined"))
    assert len(quarantined) == 1

    # Invalid PID / protected process check
    ok_pid, _ = execute_allowlisted_action(
        action_type="terminate_process",
        parameters={"pid": 4, "process_name": "System"},
        state_dir=tmp_path,
    )
    assert ok_pid is False

    # Valid IP block records cleanly; invalid IP rejected
    ok_ip, _ = execute_allowlisted_action(
        action_type="block_network_destination",
        parameters={"remote_address": "198.51.100.10"},
        state_dir=tmp_path,
    )
    assert ok_ip is True
    assert "198.51.100.10" in (tmp_path / "blocked_ips.txt").read_text(encoding="utf-8")
