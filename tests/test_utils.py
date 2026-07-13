"""Unit tests for scanner.utils."""

from __future__ import annotations

import shutil
import socket
import tempfile
import unittest
from pathlib import Path

from scanner.utils import (
    calculate_percentage,
    ensure_reports_directory,
    format_address_for_socket,
    format_elapsed_time,
    is_valid_ip,
    is_valid_ipv6,
    pluralize,
    resolve_hostname,
    resolve_target,
)


class TestIsValidIpv6(unittest.TestCase):
    """Tests for is_valid_ipv6."""

    def test_valid_ipv6(self) -> None:
        self.assertTrue(is_valid_ipv6("::1"))

    def test_ipv4_is_not_valid_ipv6(self) -> None:
        self.assertFalse(is_valid_ipv6("127.0.0.1"))

    def test_garbage_string_invalid(self) -> None:
        self.assertFalse(is_valid_ipv6("not-an-ip"))


class TestResolveTarget(unittest.TestCase):
    """Tests for resolve_target (dual-stack resolution)."""

    def test_ipv4_passthrough(self) -> None:
        ip_address, family = resolve_target("127.0.0.1")
        self.assertEqual(ip_address, "127.0.0.1")
        self.assertEqual(family, socket.AF_INET)

    def test_ipv6_passthrough(self) -> None:
        ip_address, family = resolve_target("::1")
        self.assertEqual(ip_address, "::1")
        self.assertEqual(family, socket.AF_INET6)

    def test_invalid_hostname_returns_none(self) -> None:
        self.assertIsNone(resolve_target("this-host-should-not-exist.invalid"))


class TestFormatAddressForSocket(unittest.TestCase):
    """Tests for format_address_for_socket."""

    def test_ipv4_returns_two_tuple(self) -> None:
        self.assertEqual(
            format_address_for_socket("127.0.0.1", 80, socket.AF_INET),
            ("127.0.0.1", 80),
        )

    def test_ipv6_returns_four_tuple(self) -> None:
        self.assertEqual(
            format_address_for_socket("::1", 80, socket.AF_INET6),
            ("::1", 80, 0, 0),
        )


class TestIsValidIp(unittest.TestCase):
    """Tests for is_valid_ip."""

    def test_valid_ip(self) -> None:
        self.assertTrue(is_valid_ip("192.168.1.1"))

    def test_invalid_ip(self) -> None:
        self.assertFalse(is_valid_ip("192.168.1.999"))

    def test_non_ip_string(self) -> None:
        self.assertFalse(is_valid_ip("localhost"))


class TestResolveHostname(unittest.TestCase):
    """Tests for resolve_hostname."""

    def test_ip_passthrough(self) -> None:
        self.assertEqual(resolve_hostname("127.0.0.1"), "127.0.0.1")

    def test_localhost_resolves(self) -> None:
        self.assertIsNotNone(resolve_hostname("localhost"))

    def test_invalid_hostname_returns_none(self) -> None:
        self.assertIsNone(resolve_hostname("this-host-should-not-exist.invalid"))


class TestFormatElapsedTime(unittest.TestCase):
    """Tests for format_elapsed_time."""

    def test_seconds_only(self) -> None:
        self.assertEqual(format_elapsed_time(0.52), "0.52 seconds")

    def test_minutes_and_seconds(self) -> None:
        result = format_elapsed_time(65)
        self.assertIn("minute", result)


class TestCalculatePercentage(unittest.TestCase):
    """Tests for calculate_percentage."""

    def test_half_complete(self) -> None:
        self.assertEqual(calculate_percentage(50, 100), 50.0)

    def test_zero_total_returns_full(self) -> None:
        self.assertEqual(calculate_percentage(0, 0), 100.0)

    def test_full_complete(self) -> None:
        self.assertEqual(calculate_percentage(100, 100), 100.0)


class TestPluralize(unittest.TestCase):
    """Tests for pluralize."""

    def test_singular(self) -> None:
        self.assertEqual(pluralize(1, "port"), "port")

    def test_plural_default(self) -> None:
        self.assertEqual(pluralize(2, "port"), "ports")

    def test_plural_custom(self) -> None:
        self.assertEqual(pluralize(2, "child", "children"), "children")


class TestEnsureReportsDirectory(unittest.TestCase):
    """Tests for ensure_reports_directory."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.mkdtemp()

    def tearDown(self) -> None:
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_creates_missing_directory(self) -> None:
        target = Path(self.temp_dir) / "nested" / "reports"
        result = ensure_reports_directory(str(target))
        self.assertTrue(result.exists())
        self.assertTrue(result.is_dir())


if __name__ == "__main__":
    unittest.main()
