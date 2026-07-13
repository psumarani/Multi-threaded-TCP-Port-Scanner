"""
core.py
=======

Core TCP connect-scan logic for the Multi-thread TCP Port Scanner.

This module is responsible for a single unit of work: attempting a TCP
connection to one (ip, port) pair, and if open, enriching the result with
service detection and banner grabbing. It has no knowledge of threading,
CLI arguments, or reporting.
"""

from __future__ import annotations

import logging
import socket
from dataclasses import dataclass

from scanner.banner import grab_banner
from scanner.config import DEFAULT_TIMEOUT
from scanner.services import detect_service
from scanner.utils import format_address_for_socket

logger = logging.getLogger("scanner")


@dataclass(frozen=True, slots=True)
class PortResult:
    """
    Result of scanning a single port.

    Attributes:
        port: The port number that was scanned.
        is_open: Whether the port is considered open.
        service: The detected service name (e.g. "http"), or "Unknown".
        banner: The grabbed banner text, or "No Banner" if none was read.
        protocol: The transport protocol scanned ("tcp" or "udp").
        state: A finer-grained state string (e.g. "open", "closed",
            "filtered", "open|filtered" for UDP results where openness
            cannot be confirmed). Defaults to "open"/"closed" based on
            ``is_open`` when not explicitly provided.
    """

    port: int
    is_open: bool
    service: str = "Unknown"
    banner: str = "No Banner"
    protocol: str = "tcp"
    state: str = ""

    def __post_init__(self) -> None:
        """Populate a default state string when one was not supplied."""
        if not self.state:
            object.__setattr__(self, "state", "open" if self.is_open else "closed")


def scan_port(
    ip_address: str,
    port: int,
    family: int = socket.AF_INET,
    timeout: float = DEFAULT_TIMEOUT,
    grab_banners: bool = True,
) -> PortResult:
    """
    Attempt a TCP connect scan against a single port.

    Opens a TCP socket to (ip_address, port). If the connection succeeds,
    the port is considered open, and service detection plus (optionally)
    banner grabbing are performed. The socket is always closed via
    ``finally`` to avoid resource leaks.

    Args:
        ip_address: The resolved IP address of the scan target (IPv4 or IPv6).
        port: The TCP port to scan.
        family: socket.AF_INET (IPv4) or socket.AF_INET6 (IPv6).
        timeout: Socket connection timeout in seconds.
        grab_banners: Whether to attempt banner grabbing on open ports.

    Returns:
        A PortResult describing the outcome of the scan for this port.
    """
    sock: socket.socket | None = None
    try:
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(timeout)

        address = format_address_for_socket(ip_address, port, family)
        connection_result = sock.connect_ex(address)

        if connection_result != 0:
            return PortResult(port=port, is_open=False, protocol="tcp")

        service = detect_service(port)
        banner = (
            grab_banner(ip_address, port, family=family) if grab_banners else "No Banner"
        )

        return PortResult(
            port=port, is_open=True, service=service, banner=banner, protocol="tcp"
        )

    except socket.timeout:
        return PortResult(port=port, is_open=False, protocol="tcp")
    except OSError as exc:
        logger.debug("Socket error scanning %s:%s - %s", ip_address, port, exc)
        return PortResult(port=port, is_open=False, protocol="tcp")
    finally:
        if sock is not None:
            sock.close()
