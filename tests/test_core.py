"""
Unit tests for scanner.core.

These tests spin up a local TCP server on an ephemeral port to verify
scan_port's behavior against a real open port, and a closed/unused port
to verify closed-port detection, without requiring network access.
"""

from __future__ import annotations

import socket
import threading
import unittest

from scanner.core import scan_port


class TestScanPort(unittest.TestCase):
    """Tests for scan_port using a local loopback server."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        cls.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        cls.server_socket.bind(("127.0.0.1", 0))
        cls.server_socket.listen(5)
        cls.open_port = cls.server_socket.getsockname()[1]

        cls.stop_event = threading.Event()
        cls.server_thread = threading.Thread(target=cls._accept_loop, daemon=True)
        cls.server_thread.start()

    @classmethod
    def _accept_loop(cls) -> None:
        cls.server_socket.settimeout(0.5)
        while not cls.stop_event.is_set():
            try:
                conn, _ = cls.server_socket.accept()
                conn.close()
            except socket.timeout:
                continue
            except OSError:
                break

    @classmethod
    def tearDownClass(cls) -> None:
        cls.stop_event.set()
        cls.server_socket.close()
        cls.server_thread.join(timeout=2)

    def test_open_port_detected(self) -> None:
        result = scan_port("127.0.0.1", self.open_port, timeout=1.0, grab_banners=False)
        self.assertTrue(result.is_open)
        self.assertEqual(result.port, self.open_port)

    def test_closed_port_detected(self) -> None:
        # Port 1 is virtually never open on a loopback test environment.
        result = scan_port("127.0.0.1", 1, timeout=0.5, grab_banners=False)
        self.assertFalse(result.is_open)


if __name__ == "__main__":
    unittest.main()
