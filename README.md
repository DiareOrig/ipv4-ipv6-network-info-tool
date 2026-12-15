# IPv4/IPv6 Network Info Tool

**Team:** NetOps Innovators (Cisco DevNet Associate — Project Activity 3, Option 2)  
**Version:** 1.0.0  

## Overview

`IPv4/IPv6 Network Info Tool` is a modular Python CLI application designed for network engineers, DevOps specialists, and IT project teams to inspect both **IPv4** and **IPv6** addresses using public REST APIs (`ipapi.co`, `ipinfo.io`, `ip-api.com`, `api64.ipify.org`) alongside offline structural and CIDR subnet analysis via Python's built-in `ipaddress` library.

## Features

- **Dual-Stack IPv4 & IPv6 Support:** Full validation, scope classification (Public, Private RFC 1918/ULA, Loopback, Link-Local, Multicast), expanded/compressed notation, and reverse DNS PTR pointers.
- **Public IP Auto-Detection:** Automatically discovers the host's public IPv4/IPv6 address when invoked without arguments.
- **Resilient Multi-Provider REST API Fallback:** Queries `ipapi.co` first and seamlessly falls back to `ipinfo.io` and `ip-api.com` on rate limits or transient network failures.
- **Batch Comparison & Colorized Output:** Displays a detailed card for single IP queries or a structured color-coded table for multiple addresses (`--no-color` supported for CI logs).
- **CIDR Subnet Calculator (`--cidr`):** Computes network address, broadcast address, subnet mask, wildcard mask, total/usable host count, and host range for IPv4 and IPv6 blocks.
- **Report Export:** Saves structured results to UTF-8 JSON (`--export-json`) and Excel-compatible UTF-8-BOM CSV (`--export-csv`).
- **Offline Local Mode (`--local`):** Runs pure structural validation without external API calls.

## Project Architecture

```text
ipv4_ipv6_network_tool/
├── main.py                    # Direct CLI launcher
├── requirements.txt           # Runtime dependencies (requests)
├── netinfo_tool/
│   ├── __init__.py            # Package version & team metadata
│   ├── __main__.py            # `python -m netinfo_tool` entry point
│   ├── validator.py           # Offline IPv4/IPv6 validation & CIDR analysis
│   ├── api_client.py          # Multi-provider REST API client & NetworkInfo model
│   ├── formatter.py           # ANSI colorized detail cards & summary tables
│   ├── exporter.py            # JSON & CSV report exporters
│   └── cli.py                 # argparse CLI orchestrator
└── tests/
    └── test_netinfo.py        # 15 unit tests (validation, fallback mocks, export, CLI)
```

## Quick Start

```bash
pip install -r requirements.txt

# 1. Auto-detect your public IPv4/IPv6 address
python -m netinfo_tool

# 2. Batch inspect IPv4 & IPv6 addresses and export reports
python -m netinfo_tool 8.8.8.8 1.1.1.1 2001:4860:4860::8888 192.168.10.1 --export-json reports/sample.json --export-csv reports/sample.csv

# 3. Calculate CIDR subnet parameters
python -m netinfo_tool --cidr 192.168.10.0/24

# 4. Run unit test suite
python -m unittest discover -s tests -v
```

## Continuing Development (Handoff Guide)

1. **Adding a new REST API provider:** Add a `_query_<provider>(self, ip: str)` method in `netinfo_tool/api_client.py` returning the normalized dictionary keys (`country`, `country_code`, `region`, `city`, `isp`, `asn`, `timezone`, `latitude`, `longitude`) and register it in `NetworkInfoClient.lookup()`.
2. **Adding new export formats (YAML/HTML/PDF):** Implement an exporter function accepting `List[NetworkInfo]` inside `netinfo_tool/exporter.py` and expose a new flag in `netinfo_tool/cli.py`.
3. **Testing:** Always mock `requests.Session` in `tests/test_netinfo.py` so CI tests remain deterministic and offline-safe.
