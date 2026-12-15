"""REST API client for querying public IPv4/IPv6 network, geolocation, ISP, and ASN data.

Implements a resilient multi-provider fallback chain:
1. ``ipapi.co`` (primary — supports both IPv4 and IPv6 natively)
2. ``ipinfo.io`` (secondary — reliable ASN/organization metadata)
3. ``ip-api.com`` (tertiary — generous free tier for IPv4/IPv6 geolocation)

Public IP auto-detection uses ``api64.ipify.org`` (dual-stack IPv4/IPv6) with
fallback to ``api.ipify.org``.
"""

from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from typing import Dict, Any, Optional
import requests

from .validator import analyze_ip


@dataclass
class NetworkInfo:
    """Unified IPv4/IPv6 intelligence record returned by the API client."""

    ip: str
    version: int
    scope: str
    country: str
    country_code: str
    region: str
    city: str
    isp: str
    asn: str
    timezone: str
    latitude: Optional[float]
    longitude: Optional[float]
    reverse_pointer: str
    exploded: str
    source_api: str
    queried_at_utc: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class NetworkInfoClient:
    """HTTP client with automatic fallback across public IP intelligence REST APIs."""

    USER_AGENT = "NetOps-Innovators-IPInfoTool/1.0"

    def __init__(self, timeout: float = 6.0, session: Optional[requests.Session] = None):
        self.timeout = timeout
        self.session = session or requests.Session()
        self.session.headers.update({"User-Agent": self.USER_AGENT})

    def detect_public_ip(self) -> str:
        """Detect the caller's current public IPv4 or IPv6 address."""
        endpoints = [
            "https://api64.ipify.org?format=json",
            "https://api.ipify.org?format=json",
        ]
        last_error: Optional[Exception] = None
        for url in endpoints:
            try:
                resp = self.session.get(url, timeout=self.timeout)
                resp.raise_for_status()
                ip_val = resp.json().get("ip", "").strip()
                if ip_val:
                    return ip_val
            except Exception as exc:  # noqa: BLE001
                last_error = exc
        raise RuntimeError(f"Failed to detect public IP address: {last_error}")

    def lookup(self, ip_str: Optional[str] = None, local_only: bool = False) -> NetworkInfo:
        """Look up geolocation, ISP, and ASN metadata for an IPv4 or IPv6 address.

        If ``ip_str`` is None, auto-detects the current public IP address.
        If ``local_only`` is True or the address is non-global (private/loopback),
        returns local structural analysis without issuing external geolocation calls.
        """
        target_ip = ip_str.strip() if ip_str else self.detect_public_ip()
        analysis = analyze_ip(target_ip)
        now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        if local_only or not analysis.is_global:
            return NetworkInfo(
                ip=analysis.address,
                version=analysis.version,
                scope=analysis.scope,
                country="Local / Non-Global",
                country_code="N/A",
                region="N/A",
                city="N/A",
                isp="Local Network",
                asn="N/A",
                timezone="N/A",
                latitude=None,
                longitude=None,
                reverse_pointer=analysis.reverse_pointer,
                exploded=analysis.exploded,
                source_api="local (ipaddress)",
                queried_at_utc=now_utc,
            )

        providers = [
            ("ipapi.co", self._query_ipapi_co),
            ("ipinfo.io", self._query_ipinfo_io),
            ("ip-api.com", self._query_ip_api_com),
        ]
        errors = []
        for provider_name, fetcher in providers:
            try:
                data = fetcher(analysis.address)
                return NetworkInfo(
                    ip=analysis.address,
                    version=analysis.version,
                    scope=analysis.scope,
                    country=data.get("country") or "Unknown",
                    country_code=data.get("country_code") or "N/A",
                    region=data.get("region") or "Unknown",
                    city=data.get("city") or "Unknown",
                    isp=data.get("isp") or "Unknown",
                    asn=data.get("asn") or "N/A",
                    timezone=data.get("timezone") or "N/A",
                    latitude=data.get("latitude"),
                    longitude=data.get("longitude"),
                    reverse_pointer=analysis.reverse_pointer,
                    exploded=analysis.exploded,
                    source_api=provider_name,
                    queried_at_utc=now_utc,
                )
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{provider_name}: {exc}")

        raise RuntimeError(
            f"All REST API providers failed for {analysis.address}: " + "; ".join(errors)
        )

    def _query_ipapi_co(self, ip: str) -> Dict[str, Any]:
        resp = self.session.get(f"https://ipapi.co/{ip}/json/", timeout=self.timeout)
        resp.raise_for_status()
        payload = resp.json()
        if payload.get("error"):
            raise ValueError(payload.get("reason", "ipapi.co error"))
        return {
            "country": payload.get("country_name"),
            "country_code": payload.get("country_code"),
            "region": payload.get("region"),
            "city": payload.get("city"),
            "isp": payload.get("org"),
            "asn": payload.get("asn"),
            "timezone": payload.get("timezone"),
            "latitude": _to_float(payload.get("latitude")),
            "longitude": _to_float(payload.get("longitude")),
        }

    def _query_ipinfo_io(self, ip: str) -> Dict[str, Any]:
        resp = self.session.get(f"https://ipinfo.io/{ip}/json", timeout=self.timeout)
        resp.raise_for_status()
        payload = resp.json()
        if "error" in payload:
            raise ValueError(str(payload["error"]))
        org_raw = payload.get("org", "") or ""
        asn, isp = _split_org(org_raw)
        lat, lon = _split_loc(payload.get("loc", ""))
        return {
            "country": payload.get("country"),
            "country_code": payload.get("country"),
            "region": payload.get("region"),
            "city": payload.get("city"),
            "isp": isp,
            "asn": asn,
            "timezone": payload.get("timezone"),
            "latitude": lat,
            "longitude": lon,
        }

    def _query_ip_api_com(self, ip: str) -> Dict[str, Any]:
        fields = "status,message,country,countryCode,regionName,city,isp,org,as,timezone,lat,lon"
        resp = self.session.get(
            f"http://ip-api.com/json/{ip}?fields={fields}", timeout=self.timeout
        )
        resp.raise_for_status()
        payload = resp.json()
        if payload.get("status") != "success":
            raise ValueError(payload.get("message", "ip-api.com failure"))
        as_raw = payload.get("as", "") or ""
        asn = as_raw.split()[0] if as_raw.startswith("AS") else "N/A"
        return {
            "country": payload.get("country"),
            "country_code": payload.get("countryCode"),
            "region": payload.get("regionName"),
            "city": payload.get("city"),
            "isp": payload.get("isp") or payload.get("org"),
            "asn": asn,
            "timezone": payload.get("timezone"),
            "latitude": _to_float(payload.get("lat")),
            "longitude": _to_float(payload.get("lon")),
        }


def _to_float(val: Any) -> Optional[float]:
    try:
        return float(val) if val is not None else None
    except (TypeError, ValueError):
        return None


def _split_org(org_raw: str) -> tuple[str, str]:
    """Split ipinfo.io 'AS15169 Google LLC' string into ('AS15169', 'Google LLC')."""
    parts = org_raw.strip().split(" ", 1)
    if parts and parts[0].startswith("AS"):
        return parts[0], (parts[1] if len(parts) > 1 else parts[0])
    return "N/A", (org_raw or "Unknown")


def _split_loc(loc_raw: str) -> tuple[Optional[float], Optional[float]]:
    """Split '37.4056,-122.0775' into (37.4056, -122.0775)."""
    if not loc_raw or "," not in loc_raw:
        return None, None
    a, b = loc_raw.split(",", 1)
    return _to_float(a), _to_float(b)
