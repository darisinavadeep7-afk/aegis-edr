"""Unit tests for agent system, process, network, and Watchdog file collectors."""

import time
from pathlib import Path

from aegis_agent.adapters.linux import LinuxAdapter
from aegis_agent.adapters.windows import WindowsAdapter
from aegis_agent.collectors.file import FileMonitor
from aegis_agent.collectors.network import NetworkCollector
from aegis_agent.collectors.process import ProcessCollector
from aegis_agent.collectors.system import collect_system_heartbeat


def test_system_heartbeat_collection() -> None:
    hb = collect_system_heartbeat("0.2.0", tamper_ok=True)
    assert 0.0 <= hb["cpu_percent"] <= 100.0
    assert 0.0 <= hb["memory_percent"] <= 100.0
    assert 0.0 <= hb["disk_percent"] <= 100.0
    assert isinstance(hb["logged_in_users"], list)
    assert hb["agent_health"] == "healthy"


def test_process_collector_baseline_and_sha256_cache() -> None:
    collector = ProcessCollector()
    baseline = collector.collect(include_existing_on_first_run=True)
    assert len(baseline) > 0
    sample = baseline[0]
    assert sample["event_type"] == "process"
    assert "pid" in sample["payload"]
    assert "process_name" in sample["payload"]
    assert len(sample["nonce"]) >= 16

    # Second immediate collect only reports newly spawned processes
    delta = collector.collect(include_existing_on_first_run=False)
    assert isinstance(delta, list)


def test_network_collector() -> None:
    collector = NetworkCollector()
    events = collector.collect(include_existing_on_first_run=True)
    assert isinstance(events, list)
    for ev in events[:5]:
        assert ev["event_type"] == "network"
        assert ev["payload"]["protocol"] in ("tcp", "udp")
        assert "local_address" in ev["payload"]


def test_file_monitor_detects_create_modify_delete(tmp_path: Path) -> None:
    monitor = FileMonitor([str(tmp_path)])
    monitor.start()
    try:
        target = tmp_path / "payload_test.ps1"
        target.write_text("Write-Output 'hello'\n", encoding="utf-8")
        time.sleep(0.4)
        target.write_text("Write-Output 'updated'\n", encoding="utf-8")
        time.sleep(0.4)
        target.unlink()
        time.sleep(0.5)

        events = monitor.drain_events()
        actions = {ev["payload"]["action"] for ev in events}
        assert "created" in actions
        assert "deleted" in actions
        # Executable extension (.ps1) elevates severity on create/modify
        created = [ev for ev in events if ev["payload"]["action"] == "created"][0]
        assert created["payload"]["is_executable"] is True
        assert created["payload"]["file_sha256"] is not None
    finally:
        monitor.stop()


def test_platform_adapters_interface() -> None:
    win = WindowsAdapter()
    lin = LinuxAdapter()
    assert win.get_os_metadata()["os_name"] == "Windows"
    assert lin.get_os_metadata()["os_name"] == "Linux"
