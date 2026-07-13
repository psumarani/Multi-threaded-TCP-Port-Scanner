"""
services.py
===========

Service name detection for open TCP ports.

Wraps ``socket.getservbyport`` to translate a port number into a common
service name (e.g. "ssh", "http", "https"), falling back to "Unknown"
when no mapping is available on the host system.
"""

from __future__ import annotations

import socket

_UNKNOWN_SERVICE: str = "Unknown"

# Fallback table for common services that may not be present in every
# system's /etc/services (or equivalent), keyed by (port, protocol).
_FALLBACK_SERVICES: dict[int, str] = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "domain",
    80: "http",
    110: "pop3",
    143: "imap",
    443: "https",
    3306: "mysql",
    3389: "ms-wbt-server",
    5432: "postgresql",
    6379: "redis",
    8080: "http-alt",
    8443: "https-alt",
    27017: "mongodb",
}


def detect_service(port: int, protocol: str = "tcp") -> str:
    """
    Detect the well-known service name associated with a given port.

    Attempts to resolve the service using ``socket.getservbyport`` first,
    then falls back to a small built-in table of common services, and
    finally returns "Unknown" if no match is found.

    Args:
        port: The TCP port number to look up.
        protocol: The protocol name (typically "tcp").

    Returns:
        The detected service name, or "Unknown" if it cannot be determined.
    """
    try:
        return socket.getservbyport(port, protocol)
    except OSError:
        pass

    return _FALLBACK_SERVICES.get(port, _UNKNOWN_SERVICE)
