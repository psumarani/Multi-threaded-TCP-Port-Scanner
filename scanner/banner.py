"""
banner.py
=========

Banner grabbing utilities for the Multi-thread TCP Port Scanner.

Provides both generic TCP banner grabbing (reading whatever a service
sends immediately after connection) and HTTP-aware banner grabbing
(sending a minimal GET request and extracting the ``Server`` header).
"""

from __future__ import annotations

import logging
import socket

from scanner.config import (
    BANNER_READ_SIZE,
    BANNER_TIMEOUT,
    HTTP_PORTS,
    HTTP_REQUEST_TEMPLATE,
)
from scanner.utils import format_address_for_socket

logger = logging.getLogger("scanner")

_NO_BANNER: str = "No Banner"


def grab_banner(
    ip_address: str,
    port: int,
    timeout: float = BANNER_TIMEOUT,
    family: int = socket.AF_INET,
) -> str:
    """
    Grab a service banner from an open TCP port.

    Dispatches to HTTP-specific banner grabbing for well-known HTTP ports,
    and falls back to generic banner grabbing for everything else.

    Args:
        ip_address: The target IP address (IPv4 or IPv6).
        port: The open port to grab a banner from.
        timeout: Socket timeout in seconds.
        family: socket.AF_INET (IPv4) or socket.AF_INET6 (IPv6).

    Returns:
        The extracted banner string, or "No Banner" if none could be read.
    """
    if port in HTTP_PORTS:
        banner = _grab_http_banner(ip_address, port, timeout, family)
        if banner != _NO_BANNER:
            return banner
        # Some HTTP-like services still respond to a generic probe.
        return _grab_generic_banner(ip_address, port, timeout, family)

    return _grab_generic_banner(ip_address, port, timeout, family)


def _grab_generic_banner(
    ip_address: str, port: int, timeout: float, family: int = socket.AF_INET
) -> str:
    """
    Grab a generic banner by opening a socket and reading available bytes.

    Args:
        ip_address: The target IP address.
        port: The open port to grab a banner from.
        timeout: Socket timeout in seconds.
        family: socket.AF_INET (IPv4) or socket.AF_INET6 (IPv6).

    Returns:
        The decoded banner string, or "No Banner" on timeout/empty response.
    """
    sock: socket.socket | None = None
    try:
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect(format_address_for_socket(ip_address, port, family))

        data = sock.recv(BANNER_READ_SIZE)
        if not data:
            return _NO_BANNER

        return data.decode(errors="ignore").strip() or _NO_BANNER

    except socket.timeout:
        return _NO_BANNER
    except (ConnectionRefusedError, OSError) as exc:
        logger.warning("Banner grab failed for %s:%s - %s", ip_address, port, exc)
        return _NO_BANNER
    finally:
        if sock is not None:
            sock.close()


def _grab_http_banner(
    ip_address: str, port: int, timeout: float, family: int = socket.AF_INET
) -> str:
    """
    Grab an HTTP server banner by sending a minimal GET request.

    Sends a "GET / HTTP/1.1" request with the appropriate Host header and
    extracts the value of the "Server" response header, if present.

    Args:
        ip_address: The target IP address.
        port: The open HTTP port to grab a banner from.
        timeout: Socket timeout in seconds.
        family: socket.AF_INET (IPv4) or socket.AF_INET6 (IPv6).

    Returns:
        The value of the Server header, or "No Banner" if unavailable.
    """
    sock: socket.socket | None = None
    try:
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect(format_address_for_socket(ip_address, port, family))

        request = HTTP_REQUEST_TEMPLATE.format(host=ip_address).encode()
        sock.sendall(request)

        response = sock.recv(BANNER_READ_SIZE).decode(errors="ignore")
        return _extract_server_header(response)

    except socket.timeout:
        return _NO_BANNER
    except (ConnectionRefusedError, OSError) as exc:
        logger.warning("HTTP banner grab failed for %s:%s - %s", ip_address, port, exc)
        return _NO_BANNER
    finally:
        if sock is not None:
            sock.close()


def _extract_server_header(http_response: str) -> str:
    """
    Extract the "Server" header value from a raw HTTP response.

    Args:
        http_response: The raw text of an HTTP response.

    Returns:
        The Server header value, or "No Banner" if the header is absent
        or the response is malformed/unexpected.
    """
    if not http_response:
        return _NO_BANNER

    for line in http_response.split("\r\n"):
        if line.lower().startswith("server:"):
            _, _, value = line.partition(":")
            return value.strip() or _NO_BANNER

    return _NO_BANNER
