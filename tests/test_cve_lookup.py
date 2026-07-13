"""Unit tests for scanner.cve_lookup."""

from __future__ import annotations

import unittest

from scanner.core import PortResult
from scanner.cve_lookup import lookup_all, lookup_banner


class TestLookupBanner(unittest.TestCase):
    """Tests for lookup_banner."""

    def test_known_vulnerable_banner_matches(self) -> None:
        matches = lookup_banner(21, "vsftpd 2.3.4")
        self.assertTrue(any("CVE-2011-2523" in m.cve_ids for m in matches))

    def test_unknown_banner_returns_no_matches(self) -> None:
        matches = lookup_banner(9999, "TotallyMadeUpService/1.0")
        self.assertEqual(matches, [])

    def test_no_banner_returns_no_matches(self) -> None:
        self.assertEqual(lookup_banner(80, "No Banner"), [])

    def test_empty_banner_returns_no_matches(self) -> None:
        self.assertEqual(lookup_banner(80, ""), [])

    def test_match_is_case_insensitive(self) -> None:
        matches = lookup_banner(21, "VSFTPD 2.3.4")
        self.assertTrue(len(matches) > 0)


class TestLookupAll(unittest.TestCase):
    """Tests for lookup_all."""

    def test_only_open_ports_are_checked(self) -> None:
        results = [
            PortResult(port=21, is_open=True, banner="vsftpd 2.3.4"),
            PortResult(port=22, is_open=False, banner="vsftpd 2.3.4"),
        ]
        matches = lookup_all(results)
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0].port, 21)

    def test_no_open_ports_returns_empty(self) -> None:
        results = [PortResult(port=80, is_open=False)]
        self.assertEqual(lookup_all(results), [])


if __name__ == "__main__":
    unittest.main()
