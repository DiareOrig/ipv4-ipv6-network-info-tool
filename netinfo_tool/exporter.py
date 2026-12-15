"""JSON and CSV exporters for IPv4/IPv6 network intelligence reports."""

import csv
import json
import os
from typing import List
from .api_client import NetworkInfo

CSV_FIELDS = [
    "ip",
    "version",
    "scope",
    "country",
    "country_code",
    "region",
    "city",
    "isp",
    "asn",
    "timezone",
    "latitude",
    "longitude",
    "reverse_pointer",
    "exploded",
    "source_api",
    "queried_at_utc",
]


def export_json(records: List[NetworkInfo], filepath: str) -> str:
    """Export NetworkInfo records to a UTF-8 pretty-printed JSON file."""
    parent = os.path.dirname(os.path.abspath(filepath))
    if parent:
        os.makedirs(parent, exist_ok=True)
    payload = {
        "tool": "IPv4/IPv6 Network Info Tool",
        "team": "NetOps Innovators",
        "count": len(records),
        "results": [r.to_dict() for r in records],
    }
    with open(filepath, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False, indent=2)
    return os.path.abspath(filepath)


def export_csv(records: List[NetworkInfo], filepath: str) -> str:
    """Export NetworkInfo records to a UTF-8-BOM CSV file (Excel-friendly)."""
    parent = os.path.dirname(os.path.abspath(filepath))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(filepath, "w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for rec in records:
            writer.writerow(rec.to_dict())
    return os.path.abspath(filepath)
