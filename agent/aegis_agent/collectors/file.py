"""Real-time file integrity monitor powered by Watchdog."""

from collections import deque
from datetime import UTC, datetime
import hashlib
from pathlib import Path
import threading
import time
from typing import Any
import uuid

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

EXECUTABLE_EXTENSIONS = {
    ".exe",
    ".dll",
    ".sys",
    ".ps1",
    ".bat",
    ".cmd",
    ".vbs",
    ".sh",
    ".so",
    ".elf",
    ".py",
}


def _safe_file_metadata(path_str: str, max_bytes: int = 25 * 1024 * 1024) -> tuple[str | None, int | None]:
    p = Path(path_str)
    try:
        st = p.stat()
        size = st.st_size
        if not p.is_file() or size > max_bytes:
            return None, size
        h = hashlib.sha256()
        with p.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        return h.hexdigest(), size
    except OSError:
        return None, None


class _AegisFileEventHandler(FileSystemEventHandler):
    def __init__(self, queue: deque[dict[str, Any]], lock: threading.Lock) -> None:
        self._queue = queue
        self._lock = lock
        self._recent_timestamps: deque[float] = deque()

    def _enqueue(
        self,
        action: str,
        src_path: str,
        dest_path: str | None = None,
    ) -> None:
        now_mono = time.monotonic()
        sha256, size = (
            _safe_file_metadata(dest_path or src_path)
            if action != "deleted"
            else (None, None)
        )
        target = dest_path or src_path
        is_exec = Path(target).suffix.lower() in EXECUTABLE_EXTENSIONS

        with self._lock:
            self._recent_timestamps.append(now_mono)
            cutoff = now_mono - 10.0
            while self._recent_timestamps and self._recent_timestamps[0] < cutoff:
                self._recent_timestamps.popleft()
            burst_count = len(self._recent_timestamps)

            severity = "high" if burst_count >= 25 else ("medium" if is_exec else "informational")
            self._queue.append(
                {
                    "event_type": "file",
                    "severity": severity,
                    "source": "watchdog_fim",
                    "nonce": uuid.uuid4().hex,
                    "occurred_at": datetime.now(UTC).isoformat(),
                    "payload": {
                        "action": action,
                        "file_path": target,
                        "previous_path": src_path if action == "moved" else None,
                        "file_sha256": sha256,
                        "file_size_bytes": size,
                        "is_executable": is_exec,
                    },
                }
            )

    def on_created(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._enqueue("created", str(event.src_path))

    def on_modified(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._enqueue("modified", str(event.src_path))

    def on_deleted(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._enqueue("deleted", str(event.src_path))

    def on_moved(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._enqueue("moved", str(event.src_path), str(event.dest_path))


class FileMonitor:
    """Watches sensitive directories asynchronously and drains queued file events."""

    def __init__(self, watch_paths: list[str]) -> None:
        self.watch_paths = [p for p in watch_paths if Path(p).exists()]
        self._queue: deque[dict[str, Any]] = deque(maxlen=5000)
        self._lock = threading.Lock()
        self._observer = Observer()
        self._started = False

    def start(self) -> None:
        if self._started:
            return
        handler = _AegisFileEventHandler(self._queue, self._lock)
        for path in self.watch_paths:
            try:
                self._observer.schedule(handler, path, recursive=True)
            except OSError:
                continue
        self._observer.start()
        self._started = True

    def stop(self) -> None:
        if self._started:
            self._observer.stop()
            self._observer.join(timeout=5.0)
            self._started = False

    def drain_events(self) -> list[dict[str, Any]]:
        with self._lock:
            items = list(self._queue)
            self._queue.clear()
            return items
