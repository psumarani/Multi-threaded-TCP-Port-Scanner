"""
syn_scanner.py
===============

SYN (half-open / "stealth") scanning for the Multi-thread TCP Port Scanner.

A SYN scan never completes the TCP three-way handshake: it sends a SYN
packet and inspects the response, then (if a SYN/ACK came back) sends a
RST to tear down the half-open connection instead of completing it with
an ACK. This requires crafting raw packets, which requires:

    1. Root / administrator privileges (raw sockets).
    2. The optional 'scapy' package (not required for TCP/UDP scanning).

Response classification:
    SYN/ACK received  -> port is open
    RST received       -> port is closed
    No response         -> port is filtered (likely dropped by a firewall)

This module performs no exploitation - it only sends a single SYN packet
per port and classifies the handshake-level response, the same technique
implemented by widely used, legitimate tools such as Nmap.
"""

from __future__ import annotations

import logging
import os
import random

from scanner.config import DEFAULT_TIMEOUT
from scanner.core import PortResult
from scanner.services import detect_service

logger = logging.getLogger("scanner")


class SynScanUnavailableError(Exception):
    """Raised when a SYN scan cannot be performed on this system/run."""


def _check_privileges() -> None:
    """
    Verify the current process has the privileges required for raw sockets.

    Raises:
        SynScanUnavailableError: If not running with root/administrator
            privileges.
    """
    has_geteuid = hasattr(os, "geteuid")
    if has_geteuid and os.geteuid() != 0:  # type: ignore[attr-defined]
        raise SynScanUnavailableError(
            "SYN scanning requires root privileges (raw sockets). "
            "Re-run with 'sudo', or use --scan-type tcp instead."
        )


def _random_source_port() -> int:
    """Pick a pseudo-random ephemeral source port for the SYN probe."""
    return random.randint(1024, 65535)


def scan_port_syn(
    ip_address: str,
    port: int,
    timeout: float = DEFAULT_TIMEOUT,
) -> PortResult:
    """
    Attempt a SYN (stealth) scan against a single TCP port.

    Args:
        ip_address: The resolved IPv4 address of the scan target.
        port: The TCP port to scan.
        timeout: How long to wait for a response, in seconds.

    Returns:
        A PortResult describing the outcome ("open", "closed", or "filtered").

    Raises:
        SynScanUnavailableError: If root privileges or the 'scapy' package
            are unavailable.
    """
    _check_privileges()

    try:
        from scapy.all import IP, TCP, sr1, send  # noqa: PLC0415 - optional dependency
    except ImportError as exc:
        raise SynScanUnavailableError(
            "SYN scanning requires the optional 'scapy' package. "
            "Install it with: pip install scapy"
        ) from exc

    source_port = _random_source_port()
    syn_packet = IP(dst=ip_address) / TCP(sport=source_port, dport=port, flags="S")

    try:
        response = sr1(syn_packet, timeout=timeout, verbose=0)
    except PermissionError as exc:
        raise SynScanUnavailableError(
            f"Insufficient permissions to open a raw socket: {exc}"
        ) from exc
    except OSError as exc:
        logger.debug("SYN scan socket error on port %s: %s", port, exc)
        return PortResult(port=port, is_open=False, protocol="tcp", state="filtered")

    if response is None:
        # No reply at all within the timeout - most likely firewalled.
        return PortResult(port=port, is_open=False, protocol="tcp", state="filtered")

    if not response.haslayer(TCP):
        return PortResult(port=port, is_open=False, protocol="tcp", state="filtered")

    tcp_layer = response.getlayer(TCP)
    flags = int(tcp_layer.flags)

    syn_ack = 0x12  # SYN + ACK
    rst_ack = 0x14  # RST + ACK

    if flags & syn_ack == syn_ack:
        # Tear down the half-open connection with a RST instead of
        # completing the handshake (this is what makes it a "stealth" scan).
        rst_packet = IP(dst=ip_address) / TCP(
            sport=source_port, dport=port, flags="R", seq=tcp_layer.ack
        )
        send(rst_packet, verbose=0)

        service = detect_service(port)
        return PortResult(
            port=port, is_open=True, service=service, protocol="tcp", state="open"
        )

    if flags & rst_ack == rst_ack or flags & 0x04:  # RST or RST+ACK
        return PortResult(port=port, is_open=False, protocol="tcp", state="closed")

    return PortResult(port=port, is_open=False, protocol="tcp", state="filtered")
