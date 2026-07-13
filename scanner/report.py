"""
report.py
=========

Report generation for the Multi-thread TCP Port Scanner.

Supports writing scan results to TXT, CSV, and JSON files inside the
configured reports directory. Each function has a single responsibility:
formatting and writing one report type.
"""

from __future__ import annotations

import csv
import html
import json
import logging
from collections import Counter
from pathlib import Path

from scanner.config import REPORTS_DIR, VALID_REPORT_FORMATS
from scanner.core import PortResult
from scanner.cve_lookup import CveMatch
from scanner.utils import ensure_reports_directory, get_timestamp

logger = logging.getLogger("scanner")


def generate_report(
    target: str,
    ip_address: str,
    results: list[PortResult],
    elapsed_seconds: float,
    report_format: str,
    output_dir: str = REPORTS_DIR,
    cve_matches: list[CveMatch] | None = None,
) -> Path:
    """
    Generate a scan report in the requested format.

    Args:
        target: The original target string supplied by the user.
        ip_address: The resolved IP address that was scanned.
        results: The list of PortResult objects from the scan.
        elapsed_seconds: Total scan duration in seconds.
        report_format: One of "txt", "csv", "json", or "html".
        output_dir: Directory in which to write the report.
        cve_matches: Optional list of CveMatch objects from CVE
            correlation, included in txt/json/html reports when provided.

    Returns:
        The Path to the generated report file.

    Raises:
        ValueError: If report_format is not a supported format.
    """
    normalized_format = report_format.strip().lower()

    if normalized_format not in VALID_REPORT_FORMATS:
        raise ValueError(
            f"Unsupported report format '{report_format}'. "
            f"Valid formats: {', '.join(sorted(VALID_REPORT_FORMATS))}."
        )

    reports_path = ensure_reports_directory(output_dir)
    filename = f"scan_{target.replace('.', '_')}_{get_timestamp()}.{normalized_format}"
    file_path = reports_path / filename

    open_ports = [r for r in results if r.is_open]
    matches = cve_matches or []

    if normalized_format == "txt":
        _write_txt_report(
            file_path, target, ip_address, open_ports, elapsed_seconds, matches
        )
    elif normalized_format == "csv":
        _write_csv_report(file_path, open_ports)
    elif normalized_format == "html":
        _write_html_report(
            file_path, target, ip_address, open_ports, elapsed_seconds, matches
        )
    else:
        _write_json_report(
            file_path, target, ip_address, open_ports, elapsed_seconds, matches
        )

    logger.info("Report written to %s", file_path)
    return file_path


def _write_txt_report(
    file_path: Path,
    target: str,
    ip_address: str,
    open_ports: list[PortResult],
    elapsed_seconds: float,
    cve_matches: list[CveMatch],
) -> None:
    """
    Write a plain-text scan report.

    Args:
        file_path: Destination file path.
        target: Original target string.
        ip_address: Resolved IP address.
        open_ports: List of open PortResult objects.
        elapsed_seconds: Total scan duration in seconds.
        cve_matches: CVE correlation matches, if any.
    """
    lines = [
        "Multi-thread TCP Port Scanner - Scan Report",
        "=" * 50,
        f"Target: {target}",
        f"Resolved IP: {ip_address}",
        f"Open Ports: {len(open_ports)}",
        f"Time Taken: {elapsed_seconds:.2f} seconds",
        "-" * 50,
    ]

    for result in open_ports:
        lines.append(
            f"{result.port}/{result.protocol}\t{result.state.upper()}\t"
            f"{result.service}\t{result.banner}"
        )

    if cve_matches:
        lines.append("-" * 50)
        lines.append("Potential Vulnerabilities (offline banner correlation):")
        for match in cve_matches:
            cve_list = ", ".join(match.cve_ids) if match.cve_ids else "Informational"
            lines.append(
                f"  Port {match.port} - {match.product} [{match.severity}] "
                f"({cve_list}): {match.description}"
            )

    file_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _write_csv_report(file_path: Path, open_ports: list[PortResult]) -> None:
    """
    Write a CSV scan report.

    Args:
        file_path: Destination file path.
        open_ports: List of open PortResult objects.
    """
    with file_path.open("w", newline="", encoding="utf-8") as csv_file:
        writer = csv.writer(csv_file)
        writer.writerow(["Port", "Protocol", "State", "Service", "Banner"])
        for result in open_ports:
            writer.writerow(
                [
                    result.port,
                    result.protocol,
                    result.state.upper(),
                    result.service,
                    result.banner,
                ]
            )


def _write_json_report(
    file_path: Path,
    target: str,
    ip_address: str,
    open_ports: list[PortResult],
    elapsed_seconds: float,
    cve_matches: list[CveMatch],
) -> None:
    """
    Write a JSON scan report.

    Args:
        file_path: Destination file path.
        target: Original target string.
        ip_address: Resolved IP address.
        open_ports: List of open PortResult objects.
        elapsed_seconds: Total scan duration in seconds.
        cve_matches: CVE correlation matches, if any.
    """
    report_data = {
        "target": target,
        "resolved_ip": ip_address,
        "open_port_count": len(open_ports),
        "time_taken_seconds": round(elapsed_seconds, 2),
        "open_ports": [
            {
                "port": result.port,
                "protocol": result.protocol,
                "state": result.state,
                "service": result.service,
                "banner": result.banner,
            }
            for result in open_ports
        ],
        "potential_vulnerabilities": [
            {
                "port": match.port,
                "product": match.product,
                "cve_ids": list(match.cve_ids),
                "severity": match.severity,
                "description": match.description,
            }
            for match in cve_matches
        ],
    }

    file_path.write_text(json.dumps(report_data, indent=2), encoding="utf-8")


def _build_bar_chart_svg(service_counts: dict[str, int]) -> str:
    """
    Build a minimal, dependency-free inline SVG bar chart of open ports
    grouped by detected service name.

    Args:
        service_counts: Mapping of service name -> number of open ports.

    Returns:
        A string of raw SVG markup (no external assets required).
    """
    if not service_counts:
        return "<p class='empty'>No open ports to chart.</p>"

    max_count = max(service_counts.values())
    bar_width = 60
    gap = 24
    chart_height = 220
    plot_height = 150

    items = sorted(service_counts.items())
    svg_width = len(items) * (bar_width + gap) + gap

    parts: list[str] = [
        f'<svg viewBox="0 0 {svg_width} {chart_height}" '
        f'xmlns="http://www.w3.org/2000/svg" width="100%" height="240" '
        f'role="img" aria-label="Open ports by service">'
    ]

    for index, (service, count) in enumerate(items):
        bar_height = int((count / max_count) * plot_height) if max_count else 0
        x_position = gap + index * (bar_width + gap)
        y_position = chart_height - bar_height - 34

        parts.append(
            f'<rect x="{x_position}" y="{y_position}" width="{bar_width}" '
            f'height="{bar_height}" fill="#2e7d32" rx="4"/>'
        )
        parts.append(
            f'<text x="{x_position + bar_width / 2}" y="{y_position - 6}" '
            f'text-anchor="middle" font-size="12" fill="#1b1b1b">{count}</text>'
        )
        parts.append(
            f'<text x="{x_position + bar_width / 2}" y="{chart_height - 10}" '
            f'text-anchor="middle" font-size="11" fill="#333333">'
            f"{html.escape(service)}</text>"
        )

    parts.append("</svg>")
    return "".join(parts)


def _write_html_report(
    file_path: Path,
    target: str,
    ip_address: str,
    open_ports: list[PortResult],
    elapsed_seconds: float,
    cve_matches: list[CveMatch],
) -> None:
    """
    Write a self-contained HTML scan report with an inline SVG bar chart.

    The report has no external dependencies (no CDN scripts/stylesheets)
    so it renders correctly even when opened offline.

    Args:
        file_path: Destination file path.
        target: Original target string.
        ip_address: Resolved IP address.
        open_ports: List of open PortResult objects.
        elapsed_seconds: Total scan duration in seconds.
        cve_matches: CVE correlation matches, if any.
    """
    service_counts = Counter(result.service for result in open_ports)
    chart_svg = _build_bar_chart_svg(dict(service_counts))

    table_rows = "\n".join(
        f"<tr><td>{result.port}</td><td>{html.escape(result.protocol)}</td>"
        f"<td class='state-{html.escape(result.state)}'>{html.escape(result.state.upper())}</td>"
        f"<td>{html.escape(result.service)}</td>"
        f"<td>{html.escape(result.banner)}</td></tr>"
        for result in open_ports
    )
    table_rows = table_rows or "<tr><td colspan='5'>No open ports found.</td></tr>"

    cve_rows = "\n".join(
        f"<tr><td>{match.port}</td><td>{html.escape(match.product)}</td>"
        f"<td>{html.escape(', '.join(match.cve_ids) or 'Informational')}</td>"
        f"<td class='sev-{html.escape(match.severity.lower())}'>{html.escape(match.severity)}</td>"
        f"<td>{html.escape(match.description)}</td></tr>"
        for match in cve_matches
    )
    cve_section = ""
    if cve_matches:
        cve_section = f"""
    <h2>Potential Vulnerabilities</h2>
    <p class="disclaimer">Offline banner correlation only - verify manually before acting.</p>
    <table>
      <thead><tr><th>Port</th><th>Product</th><th>CVE IDs</th><th>Severity</th><th>Description</th></tr></thead>
      <tbody>
        {cve_rows}
      </tbody>
    </table>
"""

    html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Scan Report - {html.escape(target)}</title>
<style>
  body {{ font-family: -apple-system, Segoe UI, Roboto, Arial, sans-serif; margin: 2rem; color: #1b1b1b; background: #fafafa; }}
  h1 {{ margin-bottom: 0.2rem; }}
  .meta {{ color: #555; margin-bottom: 1.5rem; }}
  .meta span {{ display: inline-block; margin-right: 1.5rem; }}
  table {{ border-collapse: collapse; width: 100%; margin-bottom: 2rem; background: #fff; }}
  th, td {{ border: 1px solid #ddd; padding: 8px 12px; text-align: left; font-size: 0.92rem; }}
  th {{ background: #2e3b4e; color: #fff; }}
  tr:nth-child(even) {{ background: #f5f5f5; }}
  .state-open {{ color: #2e7d32; font-weight: bold; }}
  .state-open\\|filtered {{ color: #b8860b; font-weight: bold; }}
  .sev-critical {{ color: #b00020; font-weight: bold; }}
  .sev-high {{ color: #d35400; font-weight: bold; }}
  .sev-medium {{ color: #b8860b; }}
  .sev-info {{ color: #555; }}
  .disclaimer {{ color: #777; font-size: 0.85rem; font-style: italic; }}
  .chart-container {{ background: #fff; border: 1px solid #ddd; padding: 1rem; margin-bottom: 2rem; }}
  footer {{ color: #999; font-size: 0.8rem; margin-top: 2rem; }}
</style>
</head>
<body>
  <h1>Multi-thread TCP Port Scanner</h1>
  <div class="meta">
    <span><strong>Target:</strong> {html.escape(target)}</span>
    <span><strong>Resolved IP:</strong> {html.escape(ip_address)}</span>
    <span><strong>Open Ports:</strong> {len(open_ports)}</span>
    <span><strong>Time Taken:</strong> {elapsed_seconds:.2f}s</span>
  </div>

  <h2>Open Ports by Service</h2>
  <div class="chart-container">
    {chart_svg}
  </div>

  <h2>Scan Results</h2>
  <table>
    <thead><tr><th>Port</th><th>Protocol</th><th>State</th><th>Service</th><th>Banner</th></tr></thead>
    <tbody>
      {table_rows}
    </tbody>
  </table>
  {cve_section}
  <footer>Generated by Multi-thread TCP Port Scanner.</footer>
</body>
</html>
"""

    file_path.write_text(html_content, encoding="utf-8")
