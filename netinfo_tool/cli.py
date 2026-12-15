"""Command-line interface for IPv4/IPv6 Network Info Tool."""

import argparse
import os
import sys
from typing import List, Optional

from . import __version__, __team__
from .api_client import NetworkInfoClient, NetworkInfo
from .exporter import export_csv, export_json
from .formatter import format_cidr_card, format_detail_card, format_summary_table
from .validator import analyze_cidr


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netinfo_tool",
        description=(
            "IPv4/IPv6 Network Info Tool — query geolocation, ISP, ASN, and CIDR "
            "metadata for IPv4 and IPv6 addresses via public REST APIs."
        ),
    )
    parser.add_argument(
        "targets",
        nargs="*",
        help="One or more IPv4/IPv6 addresses to inspect (omit to auto-detect public IP).",
    )
    parser.add_argument(
        "--cidr",
        metavar="SUBNET",
        help="Analyze an IPv4/IPv6 CIDR subnet (e.g. 192.168.10.0/24 or 2001:db8::/64).",
    )
    parser.add_argument(
        "--local",
        action="store_true",
        help="Perform offline structural analysis only without calling external APIs.",
    )
    parser.add_argument(
        "--export-json",
        metavar="PATH",
        help="Export lookup results to a JSON file.",
    )
    parser.add_argument(
        "--export-csv",
        metavar="PATH",
        help="Export lookup results to a CSV file.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=6.0,
        help="HTTP timeout in seconds per API provider (default: 6.0).",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color codes in terminal output.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__} ({__team__})",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    # Enable ANSI escape sequences on Windows consoles when supported
    if os.name == "nt":
        os.system("")

    parser = build_parser()
    args = parser.parse_args(argv)
    use_color = not args.no_color

    if args.cidr:
        try:
            cidr_info = analyze_cidr(args.cidr)
            print(format_cidr_card(cidr_info, use_color=use_color))
        except ValueError as exc:
            print(f"[ERROR] {exc}", file=sys.stderr)
            return 2
        if not args.targets:
            return 0

    client = NetworkInfoClient(timeout=args.timeout)
    targets = args.targets if args.targets else [None]
    records: List[NetworkInfo] = []

    for ip in targets:
        try:
            info = client.lookup(ip, local_only=args.local)
            records.append(info)
        except (ValueError, RuntimeError) as exc:
            print(f"[ERROR] {exc}", file=sys.stderr)
            return 1

    if len(records) == 1:
        print(format_detail_card(records[0], use_color=use_color))
    else:
        print(format_summary_table(records, use_color=use_color))

    if args.export_json:
        saved = export_json(records, args.export_json)
        print(f"[EXPORT] JSON saved to: {saved}")
    if args.export_csv:
        saved = export_csv(records, args.export_csv)
        print(f"[EXPORT] CSV saved to: {saved}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
