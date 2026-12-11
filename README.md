# Pingtester-script

[![Python CI](https://github.com/Zektopic/Pingtester-script/actions/workflows/python-app.yml/badge.svg)](https://github.com/Zektopic/Pingtester-script/actions/workflows/python-app.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

A fast, security-hardened concurrent ICMP ping scanner in Python (`testping1.py`) that checks host reachability across an IPv4 or IPv6 range (up to 256 addresses per scan) with a live `tqdm` progress bar.

## Features

- **Concurrent Scanning**: Uses `concurrent.futures.ThreadPoolExecutor` (up to 256 workers) and lazy `map()` IP generation for low memory overhead.
- **Flexible CLI & CIDR Support**: Scan by `--start`/`--end` IP bounds or `--cidr` notation, configure `--timeout` and `--workers`, and interrupt cleanly with `Ctrl+C`.
- **SSRF & Input Hardening**:
  - Resolves the `ping` binary strictly from trusted system directories (`/bin:/usr/bin:/sbin:/usr/sbin`) and executes without a shell (`shell=False`, `--` argument delimiter).
  - Blocks loopback, link-local, multicast, unspecified, reserved, CGNAT, site-local, and IPv4-embedded/tunneled IPv6 addresses (`::ffff:0:0/96`, 6to4, Teredo, NAT64, SIIT, ISATAP) by default.
  - Supports explicit `--allow-private` opt-in for RFC 1918 IPv4 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) and RFC 4193 IPv6 ULA (`fc00::/7`) LAN ranges while keeping dangerous ranges blocked.
  - Enforces strict type checks (rejecting booleans and out-of-range integers), input length bounds, IPv6 `scope_id` validation, and `repr()`-escaped error logging to prevent CRLF log injection.

## Repository Structure

```text
.
├── .github/
│   ├── dependabot.yml             # Weekly dependency updates for pip and github-actions
│   └── workflows/
│       └── python-app.yml         # Syntax check and unittest CI workflow
├── .gitignore
├── LICENSE                        # MIT License
├── README.md
├── SECURITY.md                    # Vulnerability disclosure policy and security notes
├── requirements.txt               # Pinned runtime dependency (tqdm>=4.66.3,<5.0.0)
├── test_testping1.py              # Unit tests for reachability, SSRF, and CLI validation
└── testping1.py                   # Concurrent ping scanner script
```

## Prerequisites

- **OS**: Linux (uses Linux `ping -n -q -c 1 -W <seconds>`) with `ping` available in `/bin`, `/usr/bin`, `/sbin`, or `/usr/sbin`.
- **Python**: Python 3.10 or newer.
- **Dependencies**: `tqdm>=4.66.3,<5.0.0` (listed in [requirements.txt](requirements.txt)).

## Installation

1. Clone the repository:
   ```bash
   git clone https://github.com/Zektopic/Pingtester-script.git
   cd Pingtester-script
   ```

2. (Recommended) Create and activate a virtual environment:
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   ```

3. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

## Usage

### Command-Line Options

| Option | Description | Default |
| --- | --- | --- |
| `--start START_IP` | Starting IPv4/IPv6 address | `192.168.43.1` |
| `--end END_IP` | Ending IPv4/IPv6 address (defaults to `--start` if omitted) | `192.168.43.254` |
| `--cidr CIDR` | CIDR block to scan (cannot be combined with `--start`/`--end`) | — |
| `--timeout SECONDS` | Per-host ping timeout in seconds (`1`–`100`) | `1` |
| `--workers COUNT` | Maximum concurrent worker threads (`1`–`256`) | `256` |
| `--allow-private` | Allow RFC 1918 IPv4 and RFC 4193 IPv6 ULA private LAN ranges | `False` |
| `-v`, `--verbose` | Enable verbose diagnostic logging | `False` |

### Examples

Scan a local RFC 1918 subnet (requires `--allow-private` because private ranges are blocked by default SSRF rules):
```bash
python3 testping1.py --cidr 192.168.43.0/24 --allow-private
```

Scan a custom IP range with a 2-second timeout and 64 workers:
```bash
python3 testping1.py --start 10.0.0.1 --end 10.0.0.50 --timeout 2 --workers 64 --allow-private
```

Scan a single public IP address:
```bash
python3 testping1.py --start 8.8.8.8
```

Run with the built-in default range (`192.168.43.1`–`192.168.43.254`) on an authorized local LAN:
```bash
python3 testping1.py --allow-private
```

> **Authorized Use Only:** Ensure you have explicit permission before scanning any network. Unauthorized scanning can disrupt services or violate acceptable-use policies.

## Testing

Run syntax verification and the full `unittest` suite:

```bash
python3 -m py_compile testping1.py test_testping1.py
python3 -m unittest discover -v
```

## Security & Contributing

- Please review [SECURITY.md](SECURITY.md) for the security model and instructions on privately reporting vulnerabilities.
- Pull requests should keep all unit tests passing and preserve strict SSRF and input-validation guarantees.

## License

This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for details.
