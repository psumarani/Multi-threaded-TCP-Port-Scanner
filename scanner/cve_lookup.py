"""
cve_lookup.py
=============

Offline banner-to-CVE correlation for the Multi-thread TCP Port Scanner.

Matches grabbed service banners against a small, curated, local database
of well-known, publicly documented vulnerabilities (identified by regex
pattern). This is purely informational/defensive triage: it performs no
network requests and contains no exploit code - it only flags that a
banner matches a publicly known vulnerable software version so the
operator can investigate and patch.

Banner-based detection is inherently approximate: services can be
patched without changing their version string, and banners can be
spoofed or disabled entirely. Treat matches as a starting point for
manual verification, not a definitive vulnerability assessment.
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass
from pathlib import Path

from scanner.config import CVE_DATABASE_FILE
from scanner.core import PortResult

logger = logging.getLogger("scanner")

_DATA_FILE = Path(__file__).parent / "data" / CVE_DATABASE_FILE


@dataclass(frozen=True, slots=True)
class CveMatch:
    """
    A single CVE correlation match against a scanned port's banner.

    Attributes:
        port: The port number the banner was grabbed from.
        product: The matched product/version description.
        cve_ids: A tuple of associated CVE identifiers (may be empty for
            general informational matches).
        severity: A rough severity label ("Info", "Medium", "High", "Critical").
        description: A short human-readable description of the issue.
    """

    port: int
    product: str
    cve_ids: tuple[str, ...]
    severity: str
    description: str


def _load_database() -> list[dict]:
    """
    Load the curated offline CVE database from disk.

    Returns:
        A list of raw database entry dictionaries. Returns an empty list
        (logging a warning) if the file is missing or malformed, so that
        CVE lookups degrade gracefully instead of crashing a scan.
    """
    try:
        with _DATA_FILE.open(encoding="utf-8") as db_file:
            return json.load(db_file)
    except (OSError, json.JSONDecodeError) as exc:
        logger.warning("Could not load CVE database (%s): %s", _DATA_FILE, exc)
        return []


_DATABASE: list[dict] = _load_database()


def lookup_banner(port: int, banner: str) -> list[CveMatch]:
    """
    Check a single banner string against the offline CVE database.

    Args:
        port: The port number the banner was grabbed from (for reporting).
        banner: The banner text to check.

    Returns:
        A list of CveMatch objects for every database entry whose pattern
        matched the banner (usually zero or one, but multiple overlapping
        matches are possible).
    """
    if not banner or banner == "No Banner":
        return []

    matches: list[CveMatch] = []

    for entry in _DATABASE:
        pattern = entry.get("pattern", "")
        try:
            if re.search(pattern, banner, re.IGNORECASE):
                matches.append(
                    CveMatch(
                        port=port,
                        product=entry.get("product", "Unknown product"),
                        cve_ids=tuple(entry.get("cve_ids", [])),
                        severity=entry.get("severity", "Info"),
                        description=entry.get("description", ""),
                    )
                )
        except re.error as exc:
            logger.warning("Invalid regex pattern '%s' in CVE database: %s", pattern, exc)

    return matches


def lookup_all(results: list[PortResult]) -> list[CveMatch]:
    """
    Run CVE correlation across every open port result in a scan.

    Args:
        results: The full list of PortResult objects from a scan.

    Returns:
        A flat list of all CveMatch objects found across all open ports,
        in port order.
    """
    all_matches: list[CveMatch] = []
    for result in results:
        if result.is_open:
            all_matches.extend(lookup_banner(result.port, result.banner))
    return all_matches
