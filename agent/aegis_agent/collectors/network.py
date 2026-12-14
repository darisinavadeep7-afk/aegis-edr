"""Network connection telemetry collector using psutil."""

from datetime import UTC, datetime
import ipaddress
import socket
from typing import Any
import uuid

import psutil

UNUSUAL_PORTS = {4444, 5555, 6666, 6667, 1337, 31337, 9001}


def _is_external_ip(addr: str | None) -> bool:
    if not addr:
        return False
    try:
        ip = ipaddress.ip_address(addr.split("%")[0])
        return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast)
    except ValueError:
        return False


class NetworkCollector:
    """Monitors active TCP/UDP sockets and associates connections with owning processes."""

    def __init__(self) -> None:
        self._seen_connections: set[tuple] = set()

    def collect(self, include_existing_on_first_run: bool = False) -> list[dict[str, Any]]:
        events: list[dict[str, Any]] = []
        current_conns: set[tuple] = set()
        first_run = len(self._seen_connections) == 0

        try:
            conns = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, OSError, RuntimeError):
            conns = []
            for proc in psutil.process_iter(["pid"]):
                try:
                    for pconn in proc.net_connections(kind="inet"):
                        conns.append(pconn)
                except (psutil.NoSuchProcess, psutil.AccessDenied, OSError, RuntimeError):
                    continue

        proc_names: dict[int, str] = {}
        for c in conns:
            if not c.laddr:
                continue
            l_ip, l_port = c.laddr.ip, c.laddr.port
            r_ip = c.raddr.ip if c.raddr else None
            r_port = c.raddr.port if c.raddr else None
            proto = "tcp" if c.type == socket.SOCK_STREAM else "udp"
            proc_pid = getattr(c, "pid", None)
            sig = (proc_pid, proto, l_ip, l_port, r_ip, r_port, c.status)
            current_conns.add(sig)

            if not first_run and sig in self._seen_connections:
                continue
            if first_run and not include_existing_on_first_run:
                continue

            proc_name = None
            if proc_pid:
                if proc_pid not in proc_names:
                    try:
                        proc_names[proc_pid] = psutil.Process(proc_pid).name()
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        proc_names[proc_pid] = "unknown"
                proc_name = proc_names[proc_pid]

            external = _is_external_ip(r_ip)
            unusual = bool(external and r_port in UNUSUAL_PORTS)
            severity = "medium" if unusual else "informational"

            events.append(
                {
                    "event_type": "network",
                    "severity": severity,
                    "source": "psutil_network",
                    "nonce": uuid.uuid4().hex,
                    "occurred_at": datetime.now(UTC).isoformat(),
                    "payload": {
                        "pid": proc_pid,
                        "process_name": proc_name,
                        "protocol": proto,
                        "local_address": l_ip,
                        "local_port": l_port,
                        "remote_address": r_ip,
                        "remote_port": r_port,
                        "connection_state": c.status or "NONE",
                        "is_external": external,
                    },
                }
            )

        self._seen_connections = current_conns
        return events
