"""
utils.py
========

Reusable, side-effect-light helper functions used across the scanner
package: IP/hostname resolution helpers, formatting utilities, time
conversion helpers, and filesystem helpers for report directories.
"""

from __future__ import annotations

import ipaddress
import socket
import time
from pathlib import Path


def is_valid_ip(value: str) -> bool:
    """
    Check whether a string is a valid IPv4 address.

    Args:
        value: The string to check.

    Returns:
        True if ``value`` is a syntactically valid IPv4 address, False otherwise.
    """
    try:
        ipaddress.IPv4Address(value)
        return True
    except ValueError:
        return False


def is_valid_ipv6(value: str) -> bool:
    """
    Check whether a string is a valid IPv6 address.

    Args:
        value: The string to check.

    Returns:
        True if ``value`` is a syntactically valid IPv6 address, False otherwise.
    """
    try:
        ipaddress.IPv6Address(value)
        return True
    except ValueError:
        return False


def resolve_hostname(target: str) -> str | None:
    """
    Resolve a hostname (or pass through an already-valid IP) to an IPv4 address.

    Kept for backward compatibility; prefer ``resolve_target`` for dual-stack
    (IPv4 + IPv6) resolution.

    Args:
        target: A hostname or IPv4 address string.

    Returns:
        The resolved IPv4 address as a string, or None if resolution failed.
    """
    if is_valid_ip(target):
        return target

    try:
        return socket.gethostbyname(target)
    except socket.gaierror:
        return None


def resolve_target(target: str, prefer_ipv6: bool = False) -> tuple[str, int] | None:
    """
    Resolve a target (IPv4 address, IPv6 address, or hostname) to an address
    and its socket address family.

    Args:
        target: A hostname, IPv4 address, or IPv6 address string.
        prefer_ipv6: If True and the hostname resolves to both families,
            prefer the IPv6 result.

    Returns:
        A tuple of (ip_address, socket.AF_INET or socket.AF_INET6), or None
        if the target could not be resolved.
    """
    if is_valid_ip(target):
        return target, socket.AF_INET

    if is_valid_ipv6(target):
        return target, socket.AF_INET6

    try:
        address_infos = socket.getaddrinfo(target, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except socket.gaierror:
        return None

    if not address_infos:
        return None

    ipv4_matches = [info for info in address_infos if info[0] == socket.AF_INET]
    ipv6_matches = [info for info in address_infos if info[0] == socket.AF_INET6]

    if prefer_ipv6 and ipv6_matches:
        return ipv6_matches[0][4][0], socket.AF_INET6

    if ipv4_matches:
        return ipv4_matches[0][4][0], socket.AF_INET

    if ipv6_matches:
        return ipv6_matches[0][4][0], socket.AF_INET6

    return None


def format_address_for_socket(
    ip_address: str, port: int, family: int
) -> tuple[str, int] | tuple[str, int, int, int]:
    """
    Build the correct sockaddr tuple shape for a given address family.

    Args:
        ip_address: The target IP address.
        port: The target port number.
        family: socket.AF_INET or socket.AF_INET6.

    Returns:
        A 2-tuple (ip, port) for IPv4, or a 4-tuple (ip, port, 0, 0) for IPv6.
    """
    if family == socket.AF_INET6:
        return ip_address, port, 0, 0
    return ip_address, port


def format_elapsed_time(seconds: float) -> str:
    """
    Format an elapsed duration in seconds into a human-readable string.

    Args:
        seconds: Elapsed time in seconds.

    Returns:
        A string such as "0.52 seconds" or "1 minute 03 seconds".
    """
    if seconds < 60:
        return f"{seconds:.2f} seconds"

    minutes, remainder = divmod(seconds, 60)
    return f"{int(minutes)} minute(s) {remainder:05.2f} seconds"


def get_timestamp() -> str:
    """
    Get the current local time formatted for use in filenames.

    Returns:
        A timestamp string in the form 'YYYYMMDD_HHMMSS'.
    """
    return time.strftime("%Y%m%d_%H%M%S")


def ensure_reports_directory(directory: str) -> Path:
    """
    Ensure the reports output directory exists, creating it if necessary.

    Args:
        directory: Path (relative or absolute) to the reports directory.

    Returns:
        A Path object pointing to the (now guaranteed to exist) directory.
    """
    path = Path(directory)
    path.mkdir(parents=True, exist_ok=True)
    return path


def calculate_percentage(completed: int, total: int) -> float:
    """
    Calculate completion percentage, guarding against division by zero.

    Args:
        completed: Number of completed units of work.
        total: Total number of units of work.

    Returns:
        Percentage complete as a float between 0.0 and 100.0.
    """
    if total <= 0:
        return 100.0
    return (completed / total) * 100.0


def pluralize(count: int, singular: str, plural: str | None = None) -> str:
    """
    Return the singular or plural form of a word based on a count.

    Args:
        count: The quantity determining which form to use.
        singular: The singular form of the word.
        plural: The plural form of the word. Defaults to ``singular + "s"``.

    Returns:
        The appropriate singular or plural word.
    """
    if count == 1:
        return singular
    return plural if plural is not None else f"{singular}s"
