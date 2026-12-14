"""Abstract interface for OS-specific telemetry adapters."""

from abc import ABC, abstractmethod
from typing import Any


class PlatformAdapter(ABC):
    """Defines OS-specific telemetry collection methods across Windows and Linux."""

    @abstractmethod
    def get_os_metadata(self) -> dict[str, str]:
        """Return os_name, os_version, architecture, hostname, and primary ip_address."""

    @abstractmethod
    def collect_persistence_indicators(self) -> list[dict[str, Any]]:
        """Inspect OS-specific startup/persistence mechanisms safely (read-only)."""

    @abstractmethod
    def collect_security_events(self) -> list[dict[str, Any]]:
        """Collect platform-specific security/auth observations."""
