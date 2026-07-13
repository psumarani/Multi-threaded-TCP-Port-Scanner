"""
Unit tests for scanner.async_engine.

Uses a local TCP server on loopback so tests don't depend on external
network access.
"""

from __future__ import annotations

import socket
import threading
import unittest

from scanner.async_engine import run_async_scan


class TestRunAsyncScan(unittest.TestCase):
    """Tests for run_async_scan using a local loopback TCP server."""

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
        ports = [self.open_port, 1]
        results = run_async_scan(
            "127.0.0.1", ports, timeout=1.0, concurrency=10, grab_banners=False
        )
        by_port = {r.port: r for r in results}
        self.assertTrue(by_port[self.open_port].is_open)

    def test_results_sorted_by_port(self) -> None:
        ports = [self.open_port, 1, 2]
        results = run_async_scan(
            "127.0.0.1", ports, timeout=0.5, concurrency=10, grab_banners=False
        )
        self.assertEqual([r.port for r in results], sorted(ports))

    def test_empty_port_list_returns_empty(self) -> None:
        self.assertEqual(run_async_scan("127.0.0.1", []), [])


if __name__ == "__main__":
    unittest.main()
