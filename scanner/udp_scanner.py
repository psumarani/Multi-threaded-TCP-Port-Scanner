"""
udp_scanner.py
===============

UDP port scanning logic for the Multi-thread TCP Port Scanner.

UDP is connectionless, so "open" cannot be confirmed the same way as a
TCP three-way handshake. This module sends an empty UDP datagram to each
target port and classifies the result:

    - A UDP response is received      -> port is open
    - No response within the timeout  -> port is open|filtered (undetermined;
      many services silently drop unsolicited datagrams)
    - The OS reports connection refused / ICMP port-unreachable
      (surfaces as ConnectionResetError/OSError on most platforms) -> closed
"""

from __future__ import annotations

import logging
import socket

from scanner.config import DEFAULT_TIMEOUT
from scanner.core import PortResult
from scanner.services import detect_service
from scanner.utils import format_address_for_socket

logger = logging.getLogger("scanner")

_NO_BANNER: str = "No Banner"


def scan_udp_port(
    ip_address: str,
    port: int,
    family: int = socket.AF_INET,
    timeout: float = DEFAULT_TIMEOUT,
) -> PortResult:
    """
    Attempt a UDP scan against a single port.

    Sends an empty datagram and waits for a response. Always closes the
    socket via ``finally`` to avoid resource leaks.

    Args:
        ip_address: The resolved IP address of the scan target.
        port: The UDP port to scan.
        family: socket.AF_INET (IPv4) or socket.AF_INET6 (IPv6).
        timeout: Socket timeout in seconds.

    Returns:
        A PortResult with protocol="udp" describing the outcome.
    """
    sock: socket.socket | None = None
    try:
        sock = socket.socket(family, socket.SOCK_DGRAM)
        sock.settimeout(timeout)

        address = format_address_for_socket(ip_address, port, family)
        sock.sendto(b"", address)

        try:
            data, _ = sock.recvfrom(1024)
            banner = data.decode(errors="ignore").strip() or _NO_BANNER
            service = detect_service(port, protocol="udp")
            return PortResult(
                port=port,
                is_open=True,
                service=service,
                banner=banner,
                protocol="udp",
                state="open",
            )
        except socket.timeout:
            # No response is the expected (and most common) outcome for a
            # filtered or silently-open UDP port; report as undetermined.
            service = detect_service(port, protocol="udp")
            return PortResult(
                port=port,
                is_open=True,
                service=service,
                banner=_NO_BANNER,
                protocol="udp",
                state="open|filtered",
            )

    except ConnectionResetError:
        # On many platforms an ICMP Port Unreachable surfaces here.
        return PortResult(port=port, is_open=False, protocol="udp", state="closed")
    except OSError as exc:
        logger.debug("UDP socket error scanning %s:%s - %s", ip_address, port, exc)
        return PortResult(port=port, is_open=False, protocol="udp", state="closed")
    finally:
        if sock is not None:
            sock.close()
