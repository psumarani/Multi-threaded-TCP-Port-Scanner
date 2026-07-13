#!/usr/bin/env python3
"""
main.py
=======

Command-line entrypoint for the Multi-thread TCP Port Scanner.

Supports two modes of operation:
    1. Interactive mode - run with no arguments and answer the prompts.
    2. CLI mode - supply arguments directly, e.g.:
       python main.py -t 192.168.1.1 -p 1-1000 --timeout 1 --threads 100 --report json

Also supports UDP and SYN (stealth) scan types, a threaded or asyncio
scan engine, IPv6 targets, Nmap-style timing/stealth profiles, and
optional offline CVE correlation against grabbed banners.

This module is intentionally thin: it parses input, delegates to the
``scanner`` package for all real work, and handles top-level presentation
and error handling.
"""

from __future__ import annotations

import argparse
import functools
import logging
import socket
import sys
import time

from colorama import Style, init as colorama_init

from scanner.async_engine import run_async_scan
from scanner.config import (
    APP_NAME,
    APP_VERSION,
    ASYNC_DEFAULT_CONCURRENCY,
    COLOR_ERROR,
    COLOR_HEADER,
    COLOR_INFO,
    COLOR_OPEN,
    COLOR_RESET,
    DEFAULT_END_PORT,
    DEFAULT_ENGINE,
    DEFAULT_SCAN_TYPE,
    DEFAULT_START_PORT,
    DEFAULT_THREADS,
    DEFAULT_TIMEOUT,
    DEFAULT_TIMING_LEVEL,
    LOG_FILE,
    LOG_FORMAT,
    SEPARATOR_WIDTH,
)
from scanner.core import PortResult, scan_port
from scanner.cve_lookup import CveMatch, lookup_all
from scanner.report import generate_report
from scanner.syn_scanner import SynScanUnavailableError, scan_port_syn
from scanner.threading import run_threaded_scan
from scanner.timing import get_timing_profile
from scanner.udp_scanner import scan_udp_port
from scanner.utils import format_elapsed_time
from scanner.validator import (
    ValidationError,
    validate_engine,
    validate_port_range,
    validate_report_format,
    validate_scan_type,
    validate_target,
    validate_threads,
    validate_timeout,
    validate_timing_level,
)

logger = logging.getLogger("scanner")


def setup_logging() -> None:
    """Configure application-wide logging to a rotating log file."""
    logging.basicConfig(
        filename=LOG_FILE,
        filemode="a",
        level=logging.INFO,
        format=LOG_FORMAT,
    )


def build_arg_parser() -> argparse.ArgumentParser:
    """
    Build the command-line argument parser.

    Returns:
        A configured ``argparse.ArgumentParser`` instance.
    """
    parser = argparse.ArgumentParser(
        prog="main.py",
        description=f"{APP_NAME} v{APP_VERSION} - a fast, modular port scanner.",
        epilog="Example: python main.py -t 192.168.1.1 -p 1-1000 --timeout 1 "
        "--threads 100 --report json",
    )
    parser.add_argument(
        "-t", "--target", type=str, help="Target IP address (IPv4/IPv6) or hostname."
    )
    parser.add_argument(
        "-p",
        "--ports",
        type=str,
        default=f"{DEFAULT_START_PORT}-{DEFAULT_END_PORT}",
        help="Port range to scan, e.g. '1-1000' (default: "
        f"{DEFAULT_START_PORT}-{DEFAULT_END_PORT}).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        help=f"Socket timeout in seconds (default: {DEFAULT_TIMEOUT}).",
    )
    parser.add_argument(
        "--threads",
        type=int,
        default=None,
        help=f"Number of worker threads (default: {DEFAULT_THREADS}, or the "
        "selected timing profile's recommendation).",
    )
    parser.add_argument(
        "--report",
        type=str,
        choices=["txt", "csv", "json", "html"],
        default=None,
        help="Generate a report in the given format after scanning.",
    )
    parser.add_argument(
        "--no-banner",
        action="store_true",
        help="Disable banner grabbing (faster scans).",
    )
    parser.add_argument(
        "--scan-type",
        type=str,
        choices=["tcp", "udp", "syn"],
        default=DEFAULT_SCAN_TYPE,
        help="Scan type: 'tcp' connect scan, 'udp' scan, or 'syn' stealth "
        f"scan (requires root). Default: {DEFAULT_SCAN_TYPE}.",
    )
    parser.add_argument(
        "--engine",
        type=str,
        choices=["thread", "async"],
        default=DEFAULT_ENGINE,
        help="Scan execution engine: threaded (default) or asyncio-based. "
        "The async engine currently only supports --scan-type tcp.",
    )
    parser.add_argument(
        "--concurrency",
        type=int,
        default=ASYNC_DEFAULT_CONCURRENCY,
        help="Max concurrent connections for the async engine "
        f"(default: {ASYNC_DEFAULT_CONCURRENCY}).",
    )
    parser.add_argument(
        "-6",
        "--ipv6",
        action="store_true",
        help="Prefer IPv6 resolution when the target hostname supports both.",
    )
    parser.add_argument(
        "--timing",
        type=int,
        choices=[0, 1, 2, 3, 4, 5],
        default=DEFAULT_TIMING_LEVEL,
        help="Timing/stealth profile, 0 (paranoid) to 5 (insane). "
        f"Default: {DEFAULT_TIMING_LEVEL} (normal).",
    )
    parser.add_argument(
        "--cve-lookup",
        action="store_true",
        help="Correlate grabbed banners against a local offline CVE database.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"{APP_NAME} v{APP_VERSION}",
    )
    return parser


def parse_port_range(port_range_str: str) -> tuple[int, int]:
    """
    Parse a port range string of the form "start-end" or a single port.

    Args:
        port_range_str: A string such as "1-1000" or "80".

    Returns:
        A tuple of (start_port, end_port).

    Raises:
        ValidationError: If the string cannot be parsed as a port range.
    """
    port_range_str = port_range_str.strip()

    if "-" in port_range_str:
        parts = port_range_str.split("-", maxsplit=1)
        try:
            start_port, end_port = int(parts[0]), int(parts[1])
        except ValueError as exc:
            raise ValidationError(
                f"Invalid port range '{port_range_str}'. Use the format 'start-end'."
            ) from exc
    else:
        try:
            start_port = end_port = int(port_range_str)
        except ValueError as exc:
            raise ValidationError(f"Invalid port value '{port_range_str}'.") from exc

    return validate_port_range(start_port, end_port)


def print_banner() -> None:
    """Print the application header banner."""
    separator = "=" * SEPARATOR_WIDTH
    print(f"{COLOR_HEADER}{separator}{COLOR_RESET}")
    print(f"{COLOR_HEADER}{APP_NAME.center(SEPARATOR_WIDTH)}{COLOR_RESET}")
    print(f"{COLOR_HEADER}{separator}{COLOR_RESET}")


def print_progress(completed: int, total: int, start_time: float) -> None:
    """
    Print an in-place progress indicator.

    Args:
        completed: Number of ports scanned so far.
        total: Total number of ports to scan.
        start_time: The time.time() value when the scan started.
    """
    percentage = (completed / total) * 100 if total else 100.0
    elapsed = time.time() - start_time
    sys.stdout.write(
        f"\r{COLOR_INFO}Scanning... {percentage:6.2f}% "
        f"({completed}/{total}) | Elapsed: {elapsed:.1f}s{COLOR_RESET}"
    )
    sys.stdout.flush()

    if completed == total:
        sys.stdout.write("\n")


def print_results(results: list[PortResult]) -> None:
    """
    Print open (or undetermined) port results in a formatted table.

    Args:
        results: The full list of PortResult objects from the scan.
    """
    displayable = [r for r in results if r.state != "closed"]

    print()
    if not displayable:
        print(f"{COLOR_INFO}No open ports found.{COLOR_RESET}")
        return

    for result in displayable:
        state_color = COLOR_OPEN if result.is_open else COLOR_INFO
        print(
            f"{Style.BRIGHT}{result.port}/{result.protocol}{Style.RESET_ALL}\t"
            f"{state_color}{result.state.upper()}{COLOR_RESET}\t"
            f"{result.service}\t"
            f"{result.banner}"
        )


def print_cve_matches(cve_matches: list[CveMatch]) -> None:
    """
    Print any CVE correlation matches found from grabbed banners.

    Args:
        cve_matches: The list of CveMatch objects to display.
    """
    if not cve_matches:
        return

    separator = "-" * SEPARATOR_WIDTH
    print(f"\n{COLOR_HEADER}{separator}{COLOR_RESET}")
    print(f"{Style.BRIGHT}Potential Vulnerabilities (offline banner match){Style.RESET_ALL}")
    print(f"{COLOR_HEADER}{separator}{COLOR_RESET}")
    for match in cve_matches:
        cve_list = ", ".join(match.cve_ids) if match.cve_ids else "Informational"
        print(
            f"{COLOR_ERROR}Port {match.port}{COLOR_RESET} - {match.product} "
            f"[{match.severity}] ({cve_list})\n  {match.description}"
        )


def print_summary(open_count: int, elapsed_seconds: float) -> None:
    """
    Print the final scan summary.

    Args:
        open_count: Number of open ports discovered.
        elapsed_seconds: Total scan duration in seconds.
    """
    separator = "-" * SEPARATOR_WIDTH
    print(f"\n{COLOR_HEADER}{separator}{COLOR_RESET}")
    print(f"{Style.BRIGHT}Scan Complete{Style.RESET_ALL}")
    print(f"Open Ports: {COLOR_OPEN}{open_count}{COLOR_RESET}")
    print(f"Time Taken: {format_elapsed_time(elapsed_seconds)}")
    print(f"{COLOR_HEADER}{separator}{COLOR_RESET}")


def run_interactive_mode() -> argparse.Namespace:
    """
    Prompt the user interactively for scan parameters.

    Returns:
        An argparse.Namespace populated as if the user had passed CLI flags.
    """
    print(f"{COLOR_INFO}No arguments supplied - starting interactive mode.{COLOR_RESET}\n")

    target = input("Enter target IP or hostname: ").strip()
    port_range = input(
        f"Enter port range [{DEFAULT_START_PORT}-{DEFAULT_END_PORT}]: "
    ).strip() or f"{DEFAULT_START_PORT}-{DEFAULT_END_PORT}"
    timeout_str = input(f"Enter timeout in seconds [{DEFAULT_TIMEOUT}]: ").strip()
    threads_str = input(f"Enter thread count [{DEFAULT_THREADS}]: ").strip()
    scan_type = input("Scan type (tcp/udp/syn) [tcp]: ").strip().lower() or "tcp"
    report_format = input(
        "Generate report? (txt/csv/json/html/none) [none]: "
    ).strip().lower() or "none"
    cve_answer = input("Run offline CVE correlation on banners? (y/N): ").strip().lower()

    namespace = argparse.Namespace(
        target=target,
        ports=port_range,
        timeout=float(timeout_str) if timeout_str else DEFAULT_TIMEOUT,
        threads=int(threads_str) if threads_str else None,
        report=None if report_format == "none" else report_format,
        no_banner=False,
        scan_type=scan_type,
        engine=DEFAULT_ENGINE,
        concurrency=ASYNC_DEFAULT_CONCURRENCY,
        ipv6=False,
        timing=DEFAULT_TIMING_LEVEL,
        cve_lookup=cve_answer in ("y", "yes"),
    )
    return namespace


def _build_scan_function(
    scan_type: str,
    ip_address: str,
    family: int,
    timeout: float,
    grab_banners: bool,
):
    """
    Build a single-argument (port -> PortResult) callable for the thread
    pool engine, bound to the chosen scan type and target parameters.

    Args:
        scan_type: One of "tcp", "udp", or "syn".
        ip_address: The resolved target IP address.
        family: socket.AF_INET or socket.AF_INET6.
        timeout: Per-connection timeout in seconds.
        grab_banners: Whether to attempt banner grabbing (TCP only).

    Returns:
        A callable of the form ``scan_function(port) -> PortResult``.
    """
    if scan_type == "tcp":
        return functools.partial(
            scan_port, ip_address, family=family, timeout=timeout, grab_banners=grab_banners
        )
    if scan_type == "udp":
        return functools.partial(
            scan_udp_port, ip_address, family=family, timeout=timeout
        )
    # scan_type == "syn"
    return functools.partial(scan_port_syn, ip_address, timeout=timeout)


def main() -> int:
    """
    Application entrypoint.

    Returns:
        Process exit code (0 for success, non-zero for failure).
    """
    colorama_init(autoreset=False)
    setup_logging()

    parser = build_arg_parser()
    args = parser.parse_args()

    if args.target is None:
        args = run_interactive_mode()

    try:
        resolved_ip, family = validate_target(args.target, prefer_ipv6=args.ipv6)
        start_port, end_port = parse_port_range(args.ports)
        timeout = validate_timeout(args.timeout)
        scan_type = validate_scan_type(args.scan_type)
        engine = validate_engine(args.engine)
        timing_level = validate_timing_level(args.timing)
        if args.report is not None:
            validate_report_format(args.report)

        timing_profile = get_timing_profile(timing_level)
        threads = validate_threads(
            args.threads if args.threads is not None else timing_profile.max_threads
        )

        if engine == "async" and scan_type != "tcp":
            raise ValidationError(
                "The async engine currently only supports --scan-type tcp. "
                "Use --engine thread for udp/syn scans."
            )
    except ValidationError as exc:
        print(f"{COLOR_ERROR}Error: {exc}{COLOR_RESET}")
        logger.error("Validation failed: %s", exc)
        return 1

    ip_version_label = "IPv6" if family == socket.AF_INET6 else "IPv4"

    print_banner()
    print(f"Target:       {args.target}")
    print(f"Resolved IP:  {resolved_ip} ({ip_version_label})")
    print(f"Port Range:   {start_port}-{end_port}")
    print(f"Scan Type:    {scan_type.upper()} | Engine: {engine}")
    print(f"Timing:       T{timing_level} ({timing_profile.name})")
    print(f"Timeout:      {timeout}s | Threads: {threads}\n")

    logger.info(
        "Scan started - target=%s resolved_ip=%s family=%s ports=%s-%s "
        "scan_type=%s engine=%s timing=T%s timeout=%s threads=%s",
        args.target,
        resolved_ip,
        ip_version_label,
        start_port,
        end_port,
        scan_type,
        engine,
        timing_level,
        timeout,
        threads,
    )

    ports_to_scan = range(start_port, end_port + 1)
    start_time = time.time()

    try:
        if engine == "async":
            results = run_async_scan(
                ip_address=resolved_ip,
                ports=ports_to_scan,
                family=family,
                timeout=timeout,
                concurrency=args.concurrency,
                grab_banners=not args.no_banner,
                progress_callback=lambda done, total: print_progress(
                    done, total, start_time
                ),
            )
        else:
            scan_function = _build_scan_function(
                scan_type, resolved_ip, family, timeout, not args.no_banner
            )
            results = run_threaded_scan(
                scan_function=scan_function,
                ports=ports_to_scan,
                max_workers=threads,
                delay_seconds=timing_profile.delay_seconds,
                progress_callback=lambda done, total: print_progress(
                    done, total, start_time
                ),
            )
    except SynScanUnavailableError as exc:
        print(f"\n{COLOR_ERROR}SYN scan unavailable: {exc}{COLOR_RESET}")
        logger.error("SYN scan unavailable: %s", exc)
        return 1
    except KeyboardInterrupt:
        print(f"\n{COLOR_ERROR}Scan interrupted by user.{COLOR_RESET}")
        logger.warning("Scan interrupted by user via KeyboardInterrupt.")
        return 130
    except PermissionError as exc:
        print(f"{COLOR_ERROR}Permission error: {exc}{COLOR_RESET}")
        logger.error("Permission error during scan: %s", exc)
        return 1
    except OSError as exc:
        print(f"{COLOR_ERROR}Network error: {exc}{COLOR_RESET}")
        logger.error("Network error during scan: %s", exc)
        return 1
    except Exception as exc:  # noqa: BLE001 - top-level safety net
        print(f"{COLOR_ERROR}Unexpected error: {exc}{COLOR_RESET}")
        logger.exception("Unexpected error during scan.")
        return 1

    elapsed_seconds = time.time() - start_time
    open_count = sum(1 for r in results if r.is_open)

    print_results(results)

    cve_matches: list[CveMatch] = []
    if args.cve_lookup:
        cve_matches = lookup_all(results)
        print_cve_matches(cve_matches)

    print_summary(open_count, elapsed_seconds)

    logger.info(
        "Scan completed - open_ports=%s elapsed=%.2fs cve_matches=%s",
        open_count,
        elapsed_seconds,
        len(cve_matches),
    )

    if args.report:
        try:
            report_path = generate_report(
                target=args.target,
                ip_address=resolved_ip,
                results=results,
                elapsed_seconds=elapsed_seconds,
                report_format=args.report,
                cve_matches=cve_matches,
            )
            print(f"\n{COLOR_INFO}Report saved to: {report_path}{COLOR_RESET}")
        except (ValueError, OSError) as exc:
            print(f"{COLOR_ERROR}Failed to write report: {exc}{COLOR_RESET}")
            logger.error("Failed to write report: %s", exc)
            return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
