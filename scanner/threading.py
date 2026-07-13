"""
threading.py
============

Multithreaded scan orchestration for the Multi-thread TCP Port Scanner.

Uses ``concurrent.futures.ThreadPoolExecutor`` to scan many ports
concurrently, safely collecting results without race conditions (each
worker returns its own immutable ``PortResult``; no shared mutable state
is written to by multiple threads).

This module is scan-type agnostic: callers supply a ``scan_function``
(e.g. a ``functools.partial`` around ``core.scan_port``,
``udp_scanner.scan_udp_port``, or ``syn_scanner.scan_port_syn``) that
takes a single port number and returns a ``PortResult``. This lets the
same thread pool engine drive TCP, UDP, and SYN scans alike.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor, as_completed

from scanner.config import DEFAULT_THREADS
from scanner.core import PortResult

logger = logging.getLogger("scanner")

ProgressCallback = Callable[[int, int], None]
"""A callback invoked as (completed_count, total_count) after each port finishes."""

ScanFunction = Callable[[int], PortResult]
"""A callable that scans a single port number and returns a PortResult."""


def run_threaded_scan(
    scan_function: ScanFunction,
    ports: Iterable[int],
    max_workers: int = DEFAULT_THREADS,
    delay_seconds: float = 0.0,
    progress_callback: ProgressCallback | None = None,
) -> list[PortResult]:
    """
    Scan multiple ports concurrently using a thread pool.

    Args:
        scan_function: A callable taking a single port number and
            returning a PortResult (e.g. a partial around scan_port,
            scan_udp_port, or scan_port_syn with target/timeout bound in).
        ports: An iterable of port numbers to scan.
        max_workers: Maximum number of concurrent worker threads.
        delay_seconds: Optional per-connection delay (rate limiting /
            stealth timing) applied before each scan_function call.
        progress_callback: Optional callable invoked after each port
            completes, receiving (completed_count, total_count).

    Returns:
        A list of PortResult objects, one per scanned port, sorted by
        port number ascending.
    """
    port_list = list(ports)
    total_ports = len(port_list)
    results: list[PortResult] = []

    if total_ports == 0:
        return results

    def _worker(port: int) -> PortResult:
        """Apply the optional rate-limiting delay, then scan one port."""
        if delay_seconds > 0:
            time.sleep(delay_seconds)
        return scan_function(port)

    completed_count = 0

    try:
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            future_to_port = {
                executor.submit(_worker, port): port for port in port_list
            }

            for future in as_completed(future_to_port):
                port = future_to_port[future]
                try:
                    result = future.result()
                    results.append(result)
                except Exception as exc:  # noqa: BLE001 - isolate per-port failures
                    logger.error("Unexpected error scanning port %s: %s", port, exc)
                    results.append(PortResult(port=port, is_open=False))
                finally:
                    completed_count += 1
                    if progress_callback is not None:
                        progress_callback(completed_count, total_ports)

    except KeyboardInterrupt:
        logger.warning("Scan interrupted by user (KeyboardInterrupt).")
        raise

    results.sort(key=lambda r: r.port)
    return results
