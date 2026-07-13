"""
scanner
=======

Multi-thread TCP Port Scanner package.

This package provides modular components for performing TCP connect
scans, including input validation, service detection, banner grabbing,
multithreaded orchestration, and report generation.

Modules:
    config: Centralized constants and default configuration values.
    utils: Reusable helper functions (validation helpers, formatting, etc.).
    validator: Input validation for targets, ports, timeouts, and threads.
    services: Service name detection for open ports.
    banner: Generic and HTTP-aware banner grabbing.
    core: Single-port TCP connect scan logic.
    threading: Multithreaded scan orchestration.
    report: TXT/CSV/JSON report generation.
"""

__version__ = "1.0.0"
__author__ = "Prasad"
