"""Process monitoring collector with SHA-256 caching and ancestry resolution."""

from datetime import UTC, datetime
import hashlib
from pathlib import Path
from typing import Any
import uuid

import psutil


class ProcessCollector:
    """Monitors newly spawned processes, resource consumption, ancestry, and executable hashes."""

    def __init__(self, max_hash_bytes: int = 50 * 1024 * 1024) -> None:
        self._seen_pids: set[int] = set()
        self._hash_cache: dict[tuple[str, float, int], str] = {}
        self._max_hash_bytes = max_hash_bytes

    def _compute_sha256(self, exe_path: str | None) -> str | None:
        if not exe_path:
            return None
        path = Path(exe_path)
        try:
            st = path.stat()
            if not path.is_file() or st.st_size > self._max_hash_bytes:
                return None
            cache_key = (exe_path, st.st_mtime, st.st_size)
            if cache_key in self._hash_cache:
                return self._hash_cache[cache_key]
            h = hashlib.sha256()
            with path.open("rb") as fh:
                for chunk in iter(lambda: fh.read(65536), b""):
                    h.update(chunk)
            digest = h.hexdigest()
            if len(self._hash_cache) > 2048:
                self._hash_cache.clear()
            self._hash_cache[cache_key] = digest
            return digest
        except OSError:
            return None

    def _build_ancestry(self, proc: psutil.Process, depth: int = 4) -> list[dict[str, Any]]:
        chain: list[dict[str, Any]] = []
        current = proc
        for _ in range(depth):
            try:
                parent = current.parent()
                if parent is None:
                    break
                chain.append({"pid": parent.pid, "name": parent.name()})
                current = parent
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                break
        return chain

    def collect(self, include_existing_on_first_run: bool = False) -> list[dict[str, Any]]:
        """Collect telemetry events for newly started processes (or baseline on first run)."""
        events: list[dict[str, Any]] = []
        current_pids: set[int] = set()
        first_run = len(self._seen_pids) == 0

        for proc in psutil.process_iter(
            ["pid", "ppid", "name", "exe", "cmdline", "username", "create_time", "cpu_percent", "memory_percent"]
        ):
            try:
                info = proc.info
                pid = info["pid"]
                current_pids.add(pid)
                if not first_run and pid in self._seen_pids:
                    continue
                if first_run and not include_existing_on_first_run:
                    continue

                exe_path = info.get("exe")
                cmdline_list = info.get("cmdline") or []
                cmdline = " ".join(cmdline_list)[:2048] if cmdline_list else None
                create_ts = info.get("create_time")
                started_at = (
                    datetime.fromtimestamp(create_ts, tz=UTC).isoformat()
                    if create_ts
                    else None
                )

                events.append(
                    {
                        "event_type": "process",
                        "severity": "informational",
                        "source": "psutil_process",
                        "nonce": uuid.uuid4().hex,
                        "occurred_at": datetime.now(UTC).isoformat(),
                        "payload": {
                            "pid": pid,
                            "ppid": info.get("ppid"),
                            "process_name": info.get("name") or "unknown",
                            "executable_path": exe_path,
                            "command_line": cmdline,
                            "username": info.get("username"),
                            "file_sha256": self._compute_sha256(exe_path),
                            "cpu_percent": round(float(info.get("cpu_percent") or 0.0), 2),
                            "memory_percent": round(float(info.get("memory_percent") or 0.0), 2),
                            "started_at": started_at,
                            "ancestry": self._build_ancestry(proc),
                        },
                    }
                )
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue

        self._seen_pids = current_pids
        return events
