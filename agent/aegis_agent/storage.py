"""Local credential storage and SQLite offline event buffer."""

from dataclasses import dataclass
import json
import os
from pathlib import Path
import sqlite3
import stat
from typing import Any


@dataclass
class AgentCredentials:
    endpoint_id: str
    organization_id: str
    agent_secret: str

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(
                {
                    "endpoint_id": self.endpoint_id,
                    "organization_id": self.organization_id,
                    "agent_secret": self.agent_secret,
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        # Restrict permissions on POSIX hosts
        try:
            os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
        except OSError:
            pass

    @classmethod
    def load(cls, path: Path) -> "AgentCredentials | None":
        if not path.exists():
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
        return cls(
            endpoint_id=data["endpoint_id"],
            organization_id=data["organization_id"],
            agent_secret=data["agent_secret"],
        )


class OfflineBuffer:
    """Durable FIFO SQLite buffer for telemetry events when the server is unreachable."""

    def __init__(self, db_path: Path, max_events: int = 10000) -> None:
        self.db_path = db_path
        self.max_events = max_events
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.db_path, timeout=10.0)

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS buffered_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    nonce TEXT NOT NULL UNIQUE,
                    event_json TEXT NOT NULL,
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            conn.commit()

    def enqueue(self, events: list[dict[str, Any]]) -> int:
        """Persist events into the local buffer, enforcing max capacity."""
        if not events:
            return 0
        inserted = 0
        with self._connect() as conn:
            for ev in events:
                try:
                    conn.execute(
                        "INSERT OR IGNORE INTO buffered_events (nonce, event_json) VALUES (?, ?)",
                        (ev["nonce"], json.dumps(ev)),
                    )
                    inserted += 1
                except sqlite3.Error:
                    continue

            # Evict oldest events if buffer exceeds max_events
            count = conn.execute("SELECT COUNT(*) FROM buffered_events").fetchone()[0]
            if count > self.max_events:
                excess = count - self.max_events
                conn.execute(
                    """
                    DELETE FROM buffered_events
                    WHERE id IN (
                        SELECT id FROM buffered_events ORDER BY id ASC LIMIT ?
                    )
                    """,
                    (excess,),
                )
            conn.commit()
        return inserted

    def peek_batch(self, limit: int = 50) -> list[tuple[int, dict[str, Any]]]:
        """Return up to `limit` oldest buffered events as (row_id, event_dict)."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, event_json FROM buffered_events ORDER BY id ASC LIMIT ?",
                (limit,),
            ).fetchall()
        return [(row_id, json.loads(raw)) for row_id, raw in rows]

    def ack_batch(self, row_ids: list[int]) -> None:
        """Delete delivered events from the offline buffer."""
        if not row_ids:
            return
        placeholders = ",".join("?" for _ in row_ids)
        with self._connect() as conn:
            conn.execute(
                f"DELETE FROM buffered_events WHERE id IN ({placeholders})",
                row_ids,
            )
            conn.commit()

    def count(self) -> int:
        with self._connect() as conn:
            return int(conn.execute("SELECT COUNT(*) FROM buffered_events").fetchone()[0])
