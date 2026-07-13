"""Unit tests for scanner.services."""

from __future__ import annotations

import unittest

from scanner.services import detect_service


class TestDetectService(unittest.TestCase):
    """Tests for detect_service."""

    def test_ssh_port(self) -> None:
        self.assertEqual(detect_service(22), "ssh")

    def test_http_port(self) -> None:
        self.assertEqual(detect_service(80), "http")

    def test_https_port(self) -> None:
        self.assertEqual(detect_service(443), "https")

    def test_unknown_port_returns_unknown(self) -> None:
        self.assertEqual(detect_service(59999), "Unknown")


if __name__ == "__main__":
    unittest.main()
