"""
config.py
=========

Centralized configuration and constants for the Multi-thread TCP Port Scanner.

This module stores default values, color definitions, and other constants
used throughout the application so that behavior can be tuned in a single
location without touching business logic elsewhere.
"""

from colorama import Fore, Style

# --------------------------------------------------------------------------
# Scan Defaults
# --------------------------------------------------------------------------

DEFAULT_TIMEOUT: float = 1.0
"""Default socket timeout (in seconds) used for each connection attempt."""

DEFAULT_THREADS: int = 100
"""Default number of worker threads used by the ThreadPoolExecutor."""

DEFAULT_START_PORT: int = 1
"""Default first port to scan when no range is supplied."""

DEFAULT_END_PORT: int = 1024
"""Default last port to scan when no range is supplied."""

MIN_PORT: int = 1
"""Lowest valid TCP port number."""

MAX_PORT: int = 65535
"""Highest valid TCP port number."""

# --------------------------------------------------------------------------
# Banner Grabbing
# --------------------------------------------------------------------------

BANNER_READ_SIZE: int = 1024
"""Number of bytes to read when grabbing a generic TCP banner."""

BANNER_TIMEOUT: float = 2.0
"""Socket timeout (in seconds) used specifically for banner grabbing."""

HTTP_PORTS: frozenset[int] = frozenset({80, 443, 8000, 8008, 8080, 8443, 8888})
"""Ports treated as HTTP(S) services for the purposes of banner grabbing."""

HTTP_REQUEST_TEMPLATE: str = (
    "GET / HTTP/1.1\r\n"
    "Host: {host}\r\n"
    "User-Agent: Professional-TCP-Port-Scanner\r\n"
    "Connection: close\r\n\r\n"
)
"""Template for the minimal HTTP GET request used during banner grabbing."""

# --------------------------------------------------------------------------
# Reporting
# --------------------------------------------------------------------------

REPORTS_DIR: str = "reports"
"""Directory (relative to the project root) where scan reports are saved."""

VALID_REPORT_FORMATS: frozenset[str] = frozenset({"txt", "csv", "json", "html"})
"""Report formats supported by the reporting module."""

# --------------------------------------------------------------------------
# Scan Types & Engines
# --------------------------------------------------------------------------

VALID_SCAN_TYPES: frozenset[str] = frozenset({"tcp", "udp", "syn"})
"""Supported scan types: TCP connect, UDP, and SYN (stealth) scans."""

DEFAULT_SCAN_TYPE: str = "tcp"
"""Default scan type used when none is specified."""

VALID_ENGINES: frozenset[str] = frozenset({"thread", "async"})
"""Supported scan execution engines."""

DEFAULT_ENGINE: str = "thread"
"""Default scan execution engine."""

ASYNC_DEFAULT_CONCURRENCY: int = 500
"""Default number of concurrent coroutines for the asyncio scan engine."""

# --------------------------------------------------------------------------
# Timing / Stealth Profiles
# --------------------------------------------------------------------------

DEFAULT_TIMING_LEVEL: int = 3
"""Default timing profile level (0=paranoid .. 5=insane), modeled on Nmap -T."""

# --------------------------------------------------------------------------
# CVE Lookup
# --------------------------------------------------------------------------

CVE_DATABASE_FILE: str = "known_vulnerabilities.json"
"""Filename (inside scanner/data/) of the curated offline CVE database."""

# --------------------------------------------------------------------------
# Logging
# --------------------------------------------------------------------------

LOG_FILE: str = "scanner.log"
"""Path to the log file written by the application."""

LOG_FORMAT: str = "%(asctime)s | %(levelname)-8s | %(message)s"
"""Format string used for log records."""

# --------------------------------------------------------------------------
# Colors (colorama)
# --------------------------------------------------------------------------

COLOR_OPEN: str = Fore.GREEN
"""Color used to highlight open ports."""

COLOR_ERROR: str = Fore.RED
"""Color used to highlight errors."""

COLOR_INFO: str = Fore.YELLOW
"""Color used to highlight informational messages."""

COLOR_HEADER: str = Fore.BLUE
"""Color used to highlight headers/banners."""

COLOR_RESET: str = Style.RESET_ALL
"""Sequence used to reset terminal color/formatting."""

# --------------------------------------------------------------------------
# CLI / Misc
# --------------------------------------------------------------------------

APP_NAME: str = "Multi-thread TCP Port Scanner"
"""Human readable application name shown in banners and reports."""

APP_VERSION: str = "1.0.0"
"""Current application version."""

SEPARATOR_WIDTH: int = 60
"""Width (in characters) of the horizontal separators used in CLI output."""
