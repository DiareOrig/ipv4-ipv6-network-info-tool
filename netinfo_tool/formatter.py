"""Formatted console table and detail card rendering with optional ANSI colors."""

from typing import List
from .api_client import NetworkInfo
from .validator import CIDRAnalysis


class Colors:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    CYAN = "\033[96m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    MAGENTA = "\033[95m"
    BLUE = "\033[94m"
    DIM = "\033[2m"


def _c(text: str, code: str, use_color: bool) -> str:
    return f"{code}{text}{Colors.RESET}" if use_color else text


def format_detail_card(info: NetworkInfo, use_color: bool = True) -> str:
    """Render a detailed key-value card for a single NetworkInfo record."""
    coords = (
        f"{info.latitude:.4f}, {info.longitude:.4f}"
        if info.latitude is not None and info.longitude is not None
        else "N/A"
    )
    rows = [
        ("IP Address", f"{info.ip} (IPv{info.version})"),
        ("Address Scope", info.scope),
        ("Location", f"{info.city}, {info.region}, {info.country} ({info.country_code})"),
        ("ISP / Organization", info.isp),
        ("ASN", info.asn),
        ("Timezone", info.timezone),
        ("Coordinates", coords),
        ("Expanded Form", info.exploded),
        ("Reverse PTR", info.reverse_pointer),
        ("Data Source", f"{info.source_api} @ {info.queried_at_utc}"),
    ]

    key_w = max(len(k) for k, _ in rows)
    val_w = max(len(str(v)) for _, v in rows)
    inner_w = key_w + val_w + 5

    top = "+" + "-" * (inner_w + 2) + "+"
    title = f" IPv{info.version} NETWORK INFO: {info.ip} "
    lines = [
        _c(top, Colors.CYAN, use_color),
        _c(f"| {title.center(inner_w)} |", Colors.BOLD + Colors.CYAN, use_color),
        _c(top, Colors.CYAN, use_color),
    ]
    for k, v in rows:
        k_pad = k.ljust(key_w)
        v_pad = str(v).ljust(val_w)
        k_str = _c(k_pad, Colors.YELLOW, use_color)
        v_col = Colors.GREEN if k in ("IP Address", "ASN", "ISP / Organization") else ""
        v_str = _c(v_pad, v_col, use_color) if v_col else v_pad
        lines.append(f"| {k_str} : {v_str} |")
    lines.append(_c(top, Colors.CYAN, use_color))
    return "\n".join(lines)


def format_summary_table(records: List[NetworkInfo], use_color: bool = True) -> str:
    """Render a multi-row ASCII table comparing multiple IPv4/IPv6 lookup results."""
    headers = ["IP Address", "Ver", "Scope", "Country", "City", "ASN", "ISP / Org", "Source"]
    table_rows = [
        [
            r.ip,
            f"IPv{r.version}",
            r.scope,
            f"{r.country} ({r.country_code})" if r.country_code != "N/A" else r.country,
            r.city,
            r.asn,
            r.isp[:28] + ("..." if len(r.isp) > 28 else ""),
            r.source_api,
        ]
        for r in records
    ]

    widths = [len(h) for h in headers]
    for row in table_rows:
        for idx, cell in enumerate(row):
            widths[idx] = max(widths[idx], len(str(cell)))

    sep = "+" + "+".join("-" * (w + 2) for w in widths) + "+"
    hdr_cells = [
        _c(h.ljust(widths[i]), Colors.BOLD + Colors.CYAN, use_color)
        for i, h in enumerate(headers)
    ]
    lines = [sep, "| " + " | ".join(hdr_cells) + " |", sep]
    for row in table_rows:
        cells = []
        for i, val in enumerate(row):
            padded = str(val).ljust(widths[i])
            if i == 0:
                padded = _c(padded, Colors.GREEN, use_color)
            elif i == 1:
                padded = _c(padded, Colors.MAGENTA, use_color)
            elif i == 5:
                padded = _c(padded, Colors.YELLOW, use_color)
            cells.append(padded)
        lines.append("| " + " | ".join(cells) + " |")
    lines.append(sep)
    return "\n".join(lines)


def format_cidr_card(cidr: CIDRAnalysis, use_color: bool = True) -> str:
    """Render a CIDR subnet breakdown card."""
    rows = [
        ("CIDR Network", f"{cidr.network} (IPv{cidr.version})"),
        ("Network Address", cidr.network_address),
        ("Broadcast Address", cidr.broadcast_address),
        ("Subnet Mask", f"{cidr.netmask} (/{cidr.prefix_length})"),
        ("Wildcard / Hostmask", cidr.hostmask),
        ("Total Addresses", f"{cidr.total_addresses:,}"),
        ("Usable Hosts", f"{cidr.usable_hosts:,}"),
        ("First Usable Host", cidr.first_usable),
        ("Last Usable Host", cidr.last_usable),
    ]
    key_w = max(len(k) for k, _ in rows)
    val_w = max(len(str(v)) for _, v in rows)
    inner_w = key_w + val_w + 5
    top = "+" + "-" * (inner_w + 2) + "+"
    title = f" CIDR SUBNET ANALYSIS: {cidr.network} "
    lines = [
        _c(top, Colors.BLUE, use_color),
        _c(f"| {title.center(inner_w)} |", Colors.BOLD + Colors.BLUE, use_color),
        _c(top, Colors.BLUE, use_color),
    ]
    for k, v in rows:
        lines.append(
            f"| {_c(k.ljust(key_w), Colors.YELLOW, use_color)} : "
            f"{_c(str(v).ljust(val_w), Colors.GREEN, use_color)} |"
        )
    lines.append(_c(top, Colors.BLUE, use_color))
    return "\n".join(lines)
