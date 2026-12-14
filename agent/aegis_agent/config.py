"""Agent configuration and persistent state paths."""

from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import platform


def default_state_dir() -> Path:
    if platform.system().lower().startswith("win"):
        base = Path(os.environ.get("PROGRAMDATA", Path.home() / ".aegis-edr"))
        return base / "AegisEDR"
    return Path("/var/lib/aegis-edr") if os.geteuid() == 0 else Path.home() / ".aegis-edr"


def _existing_paths(paths: list[str]) -> list[str]:
    result: list[str] = []
    for p in paths:
        try:
            if Path(p).exists():
                result.append(p)
        except OSError:
            continue
    return result


def default_monitored_paths() -> list[str]:
    if platform.system().lower().startswith("win"):
        return _existing_paths(
            [
                r"C:\Windows\System32\drivers\etc",
                r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup",
            ]
        )
    return _existing_paths(["/etc/cron.d", "/etc/systemd/system", "/etc/sudoers.d"])


@dataclass
class AgentConfig:
    server_url: str = "https://127.0.0.1:8000/api/v1"
    state_dir: Path = field(default_factory=default_state_dir)
    verify_tls: bool = True
    ca_bundle_path: str | None = None
    heartbeat_interval_seconds: int = 30
    telemetry_interval_seconds: int = 15
    batch_size: int = 50
    max_buffer_events: int = 10000
    monitored_paths: list[str] = field(default_factory=default_monitored_paths)
    agent_version: str = "0.2.0"

    @property
    def credentials_path(self) -> Path:
        return self.state_dir / "credentials.json"

    @property
    def buffer_db_path(self) -> Path:
        return self.state_dir / "offline_buffer.db"

    @property
    def config_path(self) -> Path:
        return self.state_dir / "agent_config.json"

    def save(self) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        payload = {
            "server_url": self.server_url,
            "verify_tls": self.verify_tls,
            "ca_bundle_path": self.ca_bundle_path,
            "heartbeat_interval_seconds": self.heartbeat_interval_seconds,
            "telemetry_interval_seconds": self.telemetry_interval_seconds,
            "batch_size": self.batch_size,
            "max_buffer_events": self.max_buffer_events,
            "monitored_paths": self.monitored_paths,
            "agent_version": self.agent_version,
        }
        self.config_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    @classmethod
    def load(cls, state_dir: Path | None = None) -> "AgentConfig":
        target_dir = state_dir or default_state_dir()
        cfg_file = target_dir / "agent_config.json"
        if not cfg_file.exists():
            return cls(state_dir=target_dir)
        data = json.loads(cfg_file.read_text(encoding="utf-8"))
        return cls(
            server_url=data.get("server_url", "https://127.0.0.1:8000/api/v1"),
            state_dir=target_dir,
            verify_tls=data.get("verify_tls", True),
            ca_bundle_path=data.get("ca_bundle_path"),
            heartbeat_interval_seconds=data.get("heartbeat_interval_seconds", 30),
            telemetry_interval_seconds=data.get("telemetry_interval_seconds", 15),
            batch_size=data.get("batch_size", 50),
            max_buffer_events=data.get("max_buffer_events", 10000),
            monitored_paths=data.get("monitored_paths", default_monitored_paths()),
            agent_version=data.get("agent_version", "0.2.0"),
        )
