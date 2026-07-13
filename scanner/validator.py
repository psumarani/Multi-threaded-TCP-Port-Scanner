"""
validator.py
============

Input validation for the Multi-thread TCP Port Scanner.

This module is responsible for validating user-supplied targets, port
ranges, timeouts, and thread counts before a scan begins. Each validator
raises a ``ValidationError`` with a clear, actionable message on failure.
"""

from __future__ import annotations

from scanner.config import (
    DEFAULT_TIMING_LEVEL,
    MAX_PORT,
    MIN_PORT,
    VALID_ENGINES,
    VALID_REPORT_FORMATS,
    VALID_SCAN_TYPES,
)
from scanner.utils import is_valid_ip, resolve_target


class ValidationError(Exception):
    """Raised when user-supplied scan input fails validation."""


def validate_target(target: str, prefer_ipv6: bool = False) -> tuple[str, int]:
    """
    Validate a target (IPv4/IPv6 address or hostname) and resolve it.

    Args:
        target: The IP address or hostname supplied by the user.
        prefer_ipv6: If True, prefer an IPv6 result when a hostname
            resolves to both address families.

    Returns:
        A tuple of (resolved_ip_address, socket.AF_INET or socket.AF_INET6).

    Raises:
        ValidationError: If the target is empty or cannot be resolved.
    """
    if not target or not target.strip():
        raise ValidationError("Target cannot be empty.")

    target = target.strip()
    resolved = resolve_target(target, prefer_ipv6=prefer_ipv6)

    if resolved is None:
        raise ValidationError(
            f"Unable to resolve target '{target}'. "
            "Please provide a valid IPv4/IPv6 address or a resolvable hostname."
        )

    return resolved


def validate_port(port: int, label: str = "Port") -> int:
    """
    Validate that a single port number is within the legal TCP range.

    Args:
        port: The port number to validate.
        label: A human-readable label used in error messages.

    Returns:
        The validated port number.

    Raises:
        ValidationError: If the port is outside the valid range.
    """
    if not isinstance(port, int) or isinstance(port, bool):
        raise ValidationError(f"{label} must be an integer.")

    if port < MIN_PORT or port > MAX_PORT:
        raise ValidationError(
            f"{label} must be between {MIN_PORT} and {MAX_PORT}, got {port}."
        )

    return port


def validate_port_range(start_port: int, end_port: int) -> tuple[int, int]:
    """
    Validate a start/end port range.

    Args:
        start_port: The first port in the range.
        end_port: The last port in the range.

    Returns:
        A tuple of (start_port, end_port) once validated.

    Raises:
        ValidationError: If either port is invalid or start_port > end_port.
    """
    validate_port(start_port, "Start port")
    validate_port(end_port, "End port")

    if start_port > end_port:
        raise ValidationError(
            f"Start port ({start_port}) cannot be greater than end port ({end_port})."
        )

    return start_port, end_port


def validate_timeout(timeout: float) -> float:
    """
    Validate a connection timeout value.

    Args:
        timeout: The timeout in seconds.

    Returns:
        The validated timeout.

    Raises:
        ValidationError: If the timeout is not a positive number.
    """
    try:
        timeout_value = float(timeout)
    except (TypeError, ValueError) as exc:
        raise ValidationError(f"Timeout must be a number, got '{timeout}'.") from exc

    if timeout_value <= 0:
        raise ValidationError(f"Timeout must be greater than 0, got {timeout_value}.")

    return timeout_value


def validate_threads(threads: int) -> int:
    """
    Validate a thread count value.

    Args:
        threads: The number of worker threads requested.

    Returns:
        The validated thread count.

    Raises:
        ValidationError: If the thread count is not a positive integer.
    """
    if not isinstance(threads, int) or isinstance(threads, bool):
        raise ValidationError(f"Thread count must be an integer, got '{threads}'.")

    if threads <= 0:
        raise ValidationError(f"Thread count must be greater than 0, got {threads}.")

    if threads > 1000:
        raise ValidationError(
            f"Thread count of {threads} is unreasonably high (max recommended: 1000)."
        )

    return threads


def validate_ip_format(value: str) -> str:
    """
    Validate that a string is a syntactically correct IPv4 address.

    Args:
        value: The IP address string to validate.

    Returns:
        The validated IP address string.

    Raises:
        ValidationError: If the value is not a valid IPv4 address.
    """
    if not is_valid_ip(value):
        raise ValidationError(f"'{value}' is not a valid IPv4 address.")
    return value


def validate_scan_type(scan_type: str) -> str:
    """
    Validate a requested scan type.

    Args:
        scan_type: One of "tcp", "udp", or "syn".

    Returns:
        The normalized (lowercased) scan type.

    Raises:
        ValidationError: If the scan type is not supported.
    """
    normalized = scan_type.strip().lower()
    if normalized not in VALID_SCAN_TYPES:
        raise ValidationError(
            f"Unsupported scan type '{scan_type}'. "
            f"Valid types: {', '.join(sorted(VALID_SCAN_TYPES))}."
        )
    return normalized


def validate_engine(engine: str) -> str:
    """
    Validate a requested scan execution engine.

    Args:
        engine: One of "thread" or "async".

    Returns:
        The normalized (lowercased) engine name.

    Raises:
        ValidationError: If the engine is not supported.
    """
    normalized = engine.strip().lower()
    if normalized not in VALID_ENGINES:
        raise ValidationError(
            f"Unsupported engine '{engine}'. "
            f"Valid engines: {', '.join(sorted(VALID_ENGINES))}."
        )
    return normalized


def validate_timing_level(level: int) -> int:
    """
    Validate a timing/stealth profile level (Nmap-style -T0 to -T5).

    Args:
        level: An integer between 0 (paranoid) and 5 (insane).

    Returns:
        The validated timing level.

    Raises:
        ValidationError: If the level is outside the 0-5 range.
    """
    if not isinstance(level, int) or isinstance(level, bool):
        raise ValidationError(f"Timing level must be an integer, got '{level}'.")

    if level < 0 or level > 5:
        raise ValidationError(
            f"Timing level must be between 0 and 5, got {level} "
            f"(default: {DEFAULT_TIMING_LEVEL})."
        )

    return level


def validate_report_format(report_format: str) -> str:
    """
    Validate a requested report output format.

    Args:
        report_format: One of "txt", "csv", "json", or "html".

    Returns:
        The normalized (lowercased) report format.

    Raises:
        ValidationError: If the format is not supported.
    """
    normalized = report_format.strip().lower()
    if normalized not in VALID_REPORT_FORMATS:
        raise ValidationError(
            f"Unsupported report format '{report_format}'. "
            f"Valid formats: {', '.join(sorted(VALID_REPORT_FORMATS))}."
        )
    return normalized
