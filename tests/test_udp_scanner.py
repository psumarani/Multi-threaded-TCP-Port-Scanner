"""
Unit tests for scanner.udp_scanner.

Uses a local UDP echo-style server on loopback so tests don't depend on
external network access.
"""

from __future__ import annotations

import socket
import threading
import unittest

from scanner.udp_scanner import scan_udp_port


class TestScanUdpPort(unittest.TestCase):
    """Tests for scan_udp_port using a local loopback UDP server."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.server_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        cls.server_socket.bind(("127.0.0.1", 0))
        cls.open_port = cls.server_socket.getsockname()[1]

        cls.stop_event = threading.Event()
        cls.server_thread = threading.Thread(target=cls._respond_loop, daemon=True)
        cls.server_thread.start()

    @classmethod
    def _respond_loop(cls) -> None:
        cls.server_socket.settimeout(0.5)
        while not cls.stop_event.is_set():
            try:
                _, addr = cls.server_socket.recvfrom(1024)
                cls.server_socket.sendto(b"PONG", addr)
            except socket.timeout:
                continue
            except OSError:
                break

    @classmethod
    def tearDownClass(cls) -> None:
        cls.stop_event.set()
        cls.server_socket.close()
        cls.server_thread.join(timeout=2)

    def test_responding_port_marked_open(self) -> None:
        result = scan_udp_port("127.0.0.1", self.open_port, timeout=1.0)
        self.assertTrue(result.is_open)
        self.assertEqual(result.protocol, "udp")
        self.assertEqual(result.state, "open")
        self.assertEqual(result.banner, "PONG")

    def test_non_responding_port_marked_open_filtered(self) -> None:
        # A high, almost-certainly-unbound loopback port with nothing
        # listening will simply time out (no ICMP guarantee in this env).
        result = scan_udp_port("127.0.0.1", 45123, timeout=0.5)
        self.assertIn(result.state, ("open|filtered", "closed"))
        self.assertEqual(result.protocol, "udp")


if __name__ == "__main__":
    unittest.main()
