"""
async_engine.py
================

Asyncio-based scanning engine for the Multi-thread TCP Port Scanner.

An alternative to the ThreadPoolExecutor engine in ``threading.py``. Using
coroutines instead of OS threads allows scanning very large port ranges
with lower per-connection overhead. Concurrency is capped with an
``asyncio.Semaphore`` to avoid exhausting file descriptors.
"""

from __future__ import annotations

import asyncio
import logging
import socket
from collections.abc import Callable, Iterable

from scanner.banner import grab_banner
from scanner.config import ASYNC_DEFAULT_CONCURRENCY, DEFAULT_TIMEOUT
from scanner.core import PortResult
from scanner.services import detect_service

logger = logging.getLogger("scanner")

ProgressCallback = Callable[[int, int], None]
"""A callback invoked as (completed_count, total_count) after each port finishes."""


async def _scan_single_port_async(
    ip_address: str,
    port: int,
    family: int,
    timeout: float,
    grab_banners: bool,
    semaphore: asyncio.Semaphore,
) -> PortResult:
    """
    Scan a single port using ``asyncio.open_connection``.

    Args:
        ip_address: The resolved IP address of the scan target.
        port: The TCP port to scan.
        family: socket.AF_INET or socket.AF_INET6.
        timeout: Connection timeout in seconds.
        grab_banners: Whether to attempt banner grabbing on open ports.
        semaphore: Concurrency limiter shared across all port coroutines.

    Returns:
        A PortResult describing the outcome of the scan for this port.
    """
    async with semaphore:
        writer: asyncio.StreamWriter | None = None
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host=ip_address, port=port, family=family),
                timeout=timeout,
            )
        except (TimeoutError, ConnectionRefusedError, OSError):
            return PortResult(port=port, is_open=False, protocol="tcp")

        service = detect_service(port)
        banner = "No Banner"

        try:
            if grab_banners:
                loop = asyncio.get_running_loop()
                # Banner grabbing (blocking socket I/O) is delegated to a
                # thread so it doesn't block the event loop.
                banner = await loop.run_in_executor(
                    None, grab_banner, ip_address, port, timeout, family
                )
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass

        return PortResult(
            port=port, is_open=True, service=service, banner=banner, protocol="tcp"
        )


async def _run_async_scan(
    ip_address: str,
    ports: list[int],
    family: int,
    timeout: float,
    concurrency: int,
    grab_banners: bool,
    progress_callback: ProgressCallback | None,
) -> list[PortResult]:
    """
    Coroutine that scans all ports concurrently, bounded by a semaphore.

    Args:
        ip_address: The resolved IP address of the scan target.
        ports: The list of ports to scan.
        family: socket.AF_INET or socket.AF_INET6.
        timeout: Per-connection timeout in seconds.
        concurrency: Maximum number of concurrent in-flight connections.
        grab_banners: Whether to attempt banner grabbing on open ports.
        progress_callback: Optional callable invoked as (completed, total).

    Returns:
        A list of PortResult objects sorted by port number ascending.
    """
    semaphore = asyncio.Semaphore(concurrency)
    total = len(ports)
    completed = 0

    async def _wrapped(port: int) -> PortResult:
        nonlocal completed
        result = await _scan_single_port_async(
            ip_address, port, family, timeout, grab_banners, semaphore
        )
        completed += 1
        if progress_callback is not None:
            progress_callback(completed, total)
        return result

    tasks = [asyncio.create_task(_wrapped(port)) for port in ports]
    results = await asyncio.gather(*tasks)
    return sorted(results, key=lambda r: r.port)


def run_async_scan(
    ip_address: str,
    ports: Iterable[int],
    family: int = socket.AF_INET,
    timeout: float = DEFAULT_TIMEOUT,
    concurrency: int = ASYNC_DEFAULT_CONCURRENCY,
    grab_banners: bool = True,
    progress_callback: ProgressCallback | None = None,
) -> list[PortResult]:
    """
    Synchronous entrypoint that runs the asyncio scan engine to completion.

    Args:
        ip_address: The resolved IP address of the scan target.
        ports: An iterable of port numbers to scan.
        family: socket.AF_INET (IPv4) or socket.AF_INET6 (IPv6).
        timeout: Per-connection timeout in seconds.
        concurrency: Maximum number of concurrent in-flight connections.
        grab_banners: Whether to attempt banner grabbing on open ports.
        progress_callback: Optional callable invoked as (completed, total).

    Returns:
        A list of PortResult objects, one per scanned port, sorted by
        port number ascending.
    """
    port_list = list(ports)
    if not port_list:
        return []

    return asyncio.run(
        _run_async_scan(
            ip_address, port_list, family, timeout, concurrency, grab_banners, progress_callback
        )
    )
