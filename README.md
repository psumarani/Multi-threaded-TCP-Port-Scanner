# Multi-threaded TCP Port Scanner

[![Tests](https://github.com/psumarani/Multi-threaded-TCP-Port-Scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/psumarani/Multi-threaded-TCP-Port-Scanner/actions/workflows/ci.yml)

A production-quality, modular, multithreaded/async port scanner built in
Python. Supports TCP connect, UDP, and SYN (stealth) scanning, IPv4/IPv6
targets, Nmap-style timing profiles, service detection, banner grabbing,
offline CVE correlation, and TXT/CSV/JSON/HTML reporting.

> ⚠️ **Legal Notice**: Only scan systems and networks you own or have
> explicit written permission to test. Unauthorized port scanning may
> violate computer misuse laws in your jurisdiction.

---

## Features

- **Multiple scan types**
  - **TCP Connect Scan** — reliable, standard socket-based scanning
  - **UDP Scan** — datagram probing with open/closed/open|filtered classification
  - **SYN (stealth) Scan** — half-open scanning via raw sockets (requires root + Scapy)
- **Two execution engines**
  - **Threaded** (`concurrent.futures.ThreadPoolExecutor`) — default, configurable worker count
  - **Async** (`asyncio`) — lower overhead for very large port ranges (TCP only)
- **IPv4 and IPv6** target support, with automatic or preferred dual-stack resolution
- **Service Detection** — maps open ports to common service names (ssh, http, https, ftp, mysql, etc.)
- **Banner Grabbing** — generic TCP banner grabs plus HTTP-aware `Server` header extraction
- **Offline CVE Correlation** — matches grabbed banners against a curated local database of well-known, publicly documented vulnerabilities (no network calls, no exploit code)
- **Timing / Stealth Profiles** — Nmap-style `-T0` (paranoid) through `-T5` (insane), controlling per-connection delay and thread ceiling
- **Input Validation** — strict validation of targets, port ranges, timeouts, thread counts, scan types, engines, and timing levels
- **Reports** — auto-generated TXT, CSV, JSON, and self-contained HTML (with an inline SVG chart) saved to `reports/`
- **Interactive & CLI modes** — run with flags for automation, or with no arguments for guided prompts
- **Colorized Output** — clear, colorized terminal output via `colorama`
- **Live Progress** — percentage complete and elapsed time while scanning
- **Logging** — all scan activity, warnings, and errors logged to `scanner.log`
- **Graceful Error Handling** — handles timeouts, DNS failures, permission errors, unreachable hosts, and `Ctrl+C` cleanly
- **Modular Architecture** — one responsibility per file, fully type-hinted and documented

---

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/psumarani/Multi-threaded-TCP-Port-Scanner.git
cd  Multi-threaded TCP Port Scanner
```

### 2. Create and activate a virtual environment

```bash
python3 -m venv venv
source venv/bin/activate      # Linux / macOS / Kali
# venv\Scripts\activate       # Windows
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

`scapy` is only required for `--scan-type syn`; TCP/UDP scans and the
async engine work without it.

---

## Requirements

- Python 3.13+
- `colorama` (required)
- `scapy` (optional, only for `--scan-type syn`)
- Root/administrator privileges (only for `--scan-type syn`, which needs raw sockets)

---

## How to Run

### Interactive Mode

Run with no arguments and follow the prompts:

```bash
python main.py
```

### CLI Mode

```bash
python main.py -t 192.168.1.1 -p 1-1000 --timeout 1 --threads 100 --report json
```

### CLI Arguments

| Flag               | Description                                                        | Default   |
|---------------------|---------------------------------------------------------------------|-----------|
| `-t`, `--target`    | Target IP address (IPv4/IPv6) or hostname                          | required* |
| `-p`, `--ports`     | Port range, e.g. `1-1000` or a single port `80`                    | `1-1024`  |
| `--timeout`         | Socket timeout in seconds                                           | `1.0`     |
| `--threads`         | Number of worker threads (threaded engine only)                    | timing profile's default |
| `--report`          | Report format: `txt`, `csv`, `json`, or `html`                     | none      |
| `--no-banner`       | Disable banner grabbing for faster scans                            | off       |
| `--scan-type`       | `tcp`, `udp`, or `syn` (SYN requires root + Scapy)                  | `tcp`     |
| `--engine`          | `thread` or `async` (async currently supports `--scan-type tcp` only) | `thread`  |
| `--concurrency`     | Max concurrent connections for the async engine                     | `500`     |
| `-6`, `--ipv6`      | Prefer IPv6 resolution when the target supports both                | off       |
| `--timing`          | Timing/stealth profile, `0` (paranoid) to `5` (insane)              | `3` (normal) |
| `--cve-lookup`      | Correlate grabbed banners against the offline CVE database          | off       |
| `-h`, `--help`      | Show help message and exit                                          | —         |
| `--version`         | Show version and exit                                                | —         |

\* If `--target` is omitted, the scanner falls back to interactive mode.

### Timing Profiles

Modeled on Nmap's `-T0`–`-T5`. Each level sets a default thread ceiling and
per-connection delay (overridable with `--threads`):

| Level | Name       | Delay/connection | Default threads |
|-------|------------|-------------------|------------------|
| 0     | paranoid   | 5.0s               | 1                |
| 1     | sneaky     | 1.0s               | 5                |
| 2     | polite     | 0.4s               | 10               |
| 3     | normal     | 0s                 | 100              |
| 4     | aggressive | 0s                 | 300              |
| 5     | insane     | 0s                 | 500              |

### Examples

```bash
# Scan the well-known ports on localhost
python main.py -t 127.0.0.1 -p 1-1024

# UDP scan of common service ports
python main.py -t 192.168.1.1 -p 53,67,123,161 --scan-type udp

# SYN (stealth) scan - requires sudo and scapy installed
sudo python main.py -t 192.168.1.1 -p 1-1000 --scan-type syn

# Async engine for a very large port range
python main.py -t 192.168.1.1 -p 1-65535 --engine async --concurrency 800

# IPv6 target
python main.py -t ::1 -p 1-1000 -6

# Polite timing profile with an HTML report and CVE correlation
python main.py -t 192.168.1.1 -p 1-1000 --timing 2 --cve-lookup --report html

# Fast scan with more threads, no banner grabbing, and a CSV report
python main.py -t 10.0.0.5 -p 1-65535 --threads 300 --no-banner --report csv
```

### Sample Output

```
============================================================
              Multi-thread TCP Port Scanner
============================================================
Target:       127.0.0.1
Resolved IP:  127.0.0.1 (IPv4)
Port Range:   1-1024
Scan Type:    TCP | Engine: thread
Timing:       T3 (normal)
Timeout:      1.0s | Threads: 100

Scanning... 100.00% (1024/1024) | Elapsed: 0.5s

22/tcp  OPEN  ssh    OpenSSH_9.6
80/tcp  OPEN  http   Apache
8000/tcp OPEN Unknown  SimpleHTTP/0.6 Python/3.13

------------------------------------------------------------
Scan Complete
Open Ports: 3
Time Taken: 0.52 seconds
------------------------------------------------------------
```

## Folder Structure

```
Multi-threaded TCP Port Scanner/
├── main.py                   # CLI entrypoint
├── requirements.txt          # Dependencies
├── README.md
├── LICENSE
├── .gitignore
├── scanner/
│   ├── __init__.py
│   ├── core.py                # Single-port TCP connect scan logic
│   ├── validator.py           # Input validation
│   ├── services.py            # Service name detection
│   ├── banner.py               # Generic + HTTP banner grabbing
│   ├── threading.py           # ThreadPoolExecutor orchestration (scan-type agnostic)
│   ├── async_engine.py         # asyncio-based scan engine
│   ├── udp_scanner.py          # UDP scan logic
│   ├── syn_scanner.py          # SYN (stealth) scan logic via raw sockets
│   ├── timing.py               # Nmap-style timing/stealth profiles
│   ├── cve_lookup.py           # Offline banner-to-CVE correlation
│   ├── report.py                # TXT/CSV/JSON/HTML report generation
│   ├── utils.py                  # Helper functions (incl. IPv4/IPv6 resolution)
│   ├── config.py                 # Constants and defaults
│   └── data/
│       └── known_vulnerabilities.json  # Curated offline CVE database
├── reports/                   # Generated scan reports (gitignored)
└── tests/                     # Unit tests
```

---

## Technologies Used

- Python 3.13
- `socket` — raw TCP/UDP connection handling
- `concurrent.futures` — thread pool based concurrency
- `asyncio` — coroutine-based scan engine
- `scapy` (optional) — raw packet crafting for SYN scans
- `colorama` — cross-platform terminal colors
- `argparse` — CLI argument parsing
- `logging` — structured application logging
- `unittest` — test suite

---

## Notes on Offline CVE Correlation

The `--cve-lookup` feature matches grabbed banners against a small,
curated, local JSON database (`scanner/data/known_vulnerabilities.json`)
of well-known, publicly documented CVEs. It performs **no network
requests** and contains **no exploit code** — it only flags that a
banner text matches a publicly known vulnerable software version so you
can investigate and patch. Banner-based detection is inherently
approximate: treat matches as a starting point for manual verification,
not a definitive vulnerability assessment.

## Notes on SYN Scanning

SYN scanning crafts raw packets and requires root/administrator
privileges plus the optional `scapy` dependency. If either is missing,
the scanner reports a clear, actionable error rather than failing
silently. On Kali:

```bash
sudo python main.py -t 192.168.1.1 -p 1-1000 --scan-type syn
```

---

## Future Improvements

- Export reports to PDF
- Service/version fingerprinting beyond static banner text (active probes)
- Rate-limit auto-tuning based on observed RTT/packet loss
- Optional live CVE lookups against NVD (network-connected environments only)
- Plugin system for custom scan modules

---

## License

Distributed under the MIT License. See `LICENSE` for details.

---

## Author

**Prasad**

 B.E. Computer Science & Design Engineer,focused on cybersecurity, ethical hacking and full-stack development.
