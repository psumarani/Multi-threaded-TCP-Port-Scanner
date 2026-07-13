"""Unit tests for scanner.validator."""

from __future__ import annotations

import socket
import unittest

from scanner.validator import (
    ValidationError,
    validate_engine,
    validate_ip_format,
    validate_port,
    validate_port_range,
    validate_report_format,
    validate_scan_type,
    validate_target,
    validate_threads,
    validate_timeout,
    validate_timing_level,
)


class TestValidateIpFormat(unittest.TestCase):
    """Tests for validate_ip_format."""

    def test_valid_ip_accepted(self) -> None:
        self.assertEqual(validate_ip_format("127.0.0.1"), "127.0.0.1")

    def test_invalid_ip_rejected(self) -> None:
        with self.assertRaises(ValidationError):
            validate_ip_format("999.999.999.999")

    def test_non_ip_string_rejected(self) -> None:
        with self.assertRaises(ValidationError):
            validate_ip_format("not-an-ip")


class TestValidateTarget(unittest.TestCase):
    """Tests for validate_target."""

    def test_empty_target_rejected(self) -> None:
        with self.assertRaises(ValidationError):
            validate_target("")

    def test_whitespace_target_rejected(self) -> None:
        with self.assertRaises(ValidationError):
            validate_target("   ")

    def test_valid_ip_target_resolves_to_itself(self) -> None:
        ip_address, family = validate_target("127.0.0.1")
        self.assertEqual(ip_address, "127.0.0.1")
        self.assertEqual(family, socket.AF_INET)

    def test_valid_ipv6_target_resolves_to_itself(self) -> None:
        ip_address, family = validate_target("::1")
        self.assertEqual(ip_address, "::1")
        self.assertEqual(family, socket.AF_INET6)

    def test_unresolvable_hostname_rejected(self) -> None:
        with self.assertRaises(ValidationError):
            validate_target("this-host-should-not-exist.invalid")


class TestValidatePort(unittest.TestCase):
    """Tests for validate_port."""

    def test_valid_port_accepted(self) -> None:
        self.assertEqual(validate_port(80), 80)

    def test_port_zero_rejected(self) -> None:
        with self.assertRaises(ValidationError):
            validate_port(0)

    def test_port_above_max_rejected(self) -> None:
        with self.assertRaises(ValidationError):
            validate_port(70000)

    def test_negative_port_rejected(self) -> None:
        with self.assertRaises(ValidationError):
            validate_port(-1)


class TestValidatePortRange(unittest.TestCase):
    """Tests for validate_port_range."""

    def test_valid_range_accepted(self) -> None:
        self.assertEqual(validate_port_range(1, 1024), (1, 1024))

    def test_inverted_range_rejected(self) -> None:
        with self.assertRaises(ValidationError):
            validate_port_range(1000, 1)

    def test_equal_start_and_end_accepted(self) -> None:
        self.assertEqual(validate_port_range(80, 80), (80, 80))


class TestValidateTimeout(unittest.TestCase):
    """Tests for validate_timeout."""

    def test_valid_timeout_accepted(self) -> None:
        self.assertEqual(validate_timeout(1.5), 1.5)

    def test_zero_timeout_rejected(self) -> None:
        with self.assertRaises(ValidationError):
            validate_timeout(0)

    def test_negative_timeout_rejected(self) -> None:
        with self.assertRaises(ValidationError):
            validate_timeout(-2)

    def test_non_numeric_timeout_rejected(self) -> None:
        with self.assertRaises(ValidationError):
            validate_timeout("abc")


class TestValidateThreads(unittest.TestCase):
    """Tests for validate_threads."""

    def test_valid_threads_accepted(self) -> None:
        self.assertEqual(validate_threads(100), 100)

    def test_zero_threads_rejected(self) -> None:
        with self.assertRaises(ValidationError):
            validate_threads(0)

    def test_excessive_threads_rejected(self) -> None:
        with self.assertRaises(ValidationError):
            validate_threads(5000)

    def test_non_integer_threads_rejected(self) -> None:
        with self.assertRaises(ValidationError):
            validate_threads(10.5)


class TestValidateScanType(unittest.TestCase):
    """Tests for validate_scan_type."""

    def test_tcp_accepted(self) -> None:
        self.assertEqual(validate_scan_type("tcp"), "tcp")

    def test_udp_accepted(self) -> None:
        self.assertEqual(validate_scan_type("UDP"), "udp")

    def test_syn_accepted(self) -> None:
        self.assertEqual(validate_scan_type("syn"), "syn")

    def test_invalid_scan_type_rejected(self) -> None:
        with self.assertRaises(ValidationError):
            validate_scan_type("icmp")


class TestValidateEngine(unittest.TestCase):
    """Tests for validate_engine."""

    def test_thread_accepted(self) -> None:
        self.assertEqual(validate_engine("thread"), "thread")

    def test_async_accepted(self) -> None:
        self.assertEqual(validate_engine("ASYNC"), "async")

    def test_invalid_engine_rejected(self) -> None:
        with self.assertRaises(ValidationError):
            validate_engine("multiprocessing")


class TestValidateTimingLevel(unittest.TestCase):
    """Tests for validate_timing_level."""

    def test_valid_levels_accepted(self) -> None:
        for level in range(6):
            self.assertEqual(validate_timing_level(level), level)

    def test_negative_level_rejected(self) -> None:
        with self.assertRaises(ValidationError):
            validate_timing_level(-1)

    def test_level_above_five_rejected(self) -> None:
        with self.assertRaises(ValidationError):
            validate_timing_level(6)

    def test_non_integer_level_rejected(self) -> None:
        with self.assertRaises(ValidationError):
            validate_timing_level(2.5)


class TestValidateReportFormat(unittest.TestCase):
    """Tests for validate_report_format."""

    def test_all_supported_formats_accepted(self) -> None:
        for fmt in ("txt", "csv", "json", "html"):
            self.assertEqual(validate_report_format(fmt.upper()), fmt)

    def test_unsupported_format_rejected(self) -> None:
        with self.assertRaises(ValidationError):
            validate_report_format("xml")


if __name__ == "__main__":
    unittest.main()
