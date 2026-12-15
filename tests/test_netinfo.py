"""Comprehensive unit tests for IPv4/IPv6 Network Info Tool.

Run with:
    python -m unittest discover -s tests -v
"""

import csv
import json
import os
import tempfile
import unittest
from unittest.mock import MagicMock

from netinfo_tool.validator import validate_ip, analyze_ip, analyze_cidr
from netinfo_tool.api_client import NetworkInfoClient, NetworkInfo, _split_org, _split_loc
from netinfo_tool.formatter import format_detail_card, format_summary_table, format_cidr_card
from netinfo_tool.exporter import export_json, export_csv
from netinfo_tool.cli import main as cli_main


class TestValidator(unittest.TestCase):
    """Tests for offline IPv4/IPv6 validation, classification, and CIDR calculations."""

    def test_valid_ipv4_public(self):
        res = analyze_ip("8.8.8.8")
        self.assertEqual(res.version, 4)
        self.assertTrue(res.is_global)
        self.assertFalse(res.is_private)
        self.assertEqual(res.scope, "Public / Global")
        self.assertEqual(res.reverse_pointer, "8.8.8.8.in-addr.arpa")

    def test_valid_ipv4_private(self):
        res = analyze_ip("192.168.1.10")
        self.assertEqual(res.version, 4)
        self.assertTrue(res.is_private)
        self.assertEqual(res.scope, "Private (RFC 1918 / ULA)")

    def test_valid_ipv6_public(self):
        res = analyze_ip("2001:4860:4860::8888")
        self.assertEqual(res.version, 6)
        self.assertTrue(res.is_global)
        self.assertEqual(res.exploded, "2001:4860:4860:0000:0000:0000:0000:8888")
        self.assertTrue(res.reverse_pointer.endswith(".ip6.arpa"))

    def test_ipv6_loopback(self):
        res = analyze_ip("::1")
        self.assertEqual(res.version, 6)
        self.assertTrue(res.is_loopback)
        self.assertEqual(res.scope, "Loopback")

    def test_invalid_ip_raises(self):
        with self.assertRaises(ValueError):
            validate_ip("999.10.0.1")
        with self.assertRaises(ValueError):
            validate_ip("")

    def test_cidr_ipv4_subnet(self):
        c = analyze_cidr("192.168.10.25/24")
        self.assertEqual(c.network, "192.168.10.0/24")
        self.assertEqual(c.network_address, "192.168.10.0")
        self.assertEqual(c.broadcast_address, "192.168.10.255")
        self.assertEqual(c.netmask, "255.255.255.0")
        self.assertEqual(c.total_addresses, 256)
        self.assertEqual(c.usable_hosts, 254)
        self.assertEqual(c.first_usable, "192.168.10.1")
        self.assertEqual(c.last_usable, "192.168.10.254")

    def test_cidr_ipv6_subnet(self):
        c = analyze_cidr("2001:db8:abcd::/64")
        self.assertEqual(c.version, 6)
        self.assertEqual(c.prefix_length, 64)
        self.assertEqual(c.total_addresses, 2**64)

    def test_invalid_cidr_raises(self):
        with self.assertRaises(ValueError):
            analyze_cidr("192.168.1.0/99")


class TestApiClient(unittest.TestCase):
    """Tests for REST API parsing, provider fallback, and private IP handling."""

    def test_split_helpers(self):
        self.assertEqual(_split_org("AS15169 Google LLC"), ("AS15169", "Google LLC"))
        self.assertEqual(_split_org("Local ISP"), ("N/A", "Local ISP"))
        self.assertEqual(_split_loc("37.4056,-122.0775"), (37.4056, -122.0775))
        self.assertEqual(_split_loc(""), (None, None))

    def test_lookup_private_ip_skips_external_api(self):
        mock_session = MagicMock()
        client = NetworkInfoClient(session=mock_session)
        info = client.lookup("10.0.0.1")
        self.assertEqual(info.source_api, "local (ipaddress)")
        self.assertEqual(info.country, "Local / Non-Global")
        mock_session.get.assert_not_called()

    def test_lookup_primary_ipapi_success(self):
        mock_resp = MagicMock()
        mock_resp.raise_for_status.return_value = None
        mock_resp.json.return_value = {
            "country_name": "United States",
            "country_code": "US",
            "region": "California",
            "city": "Mountain View",
            "org": "GOOGLE",
            "asn": "AS15169",
            "timezone": "America/Los_Angeles",
            "latitude": 37.4223,
            "longitude": -122.0848,
        }
        mock_session = MagicMock()
        mock_session.get.return_value = mock_resp
        client = NetworkInfoClient(session=mock_session)

        info = client.lookup("8.8.8.8")
        self.assertEqual(info.source_api, "ipapi.co")
        self.assertEqual(info.asn, "AS15169")
        self.assertEqual(info.city, "Mountain View")

    def test_lookup_fallback_to_ipinfo(self):
        fail_resp = MagicMock()
        fail_resp.raise_for_status.side_effect = RuntimeError("429 Too Many Requests")

        ok_resp = MagicMock()
        ok_resp.raise_for_status.return_value = None
        ok_resp.json.return_value = {
            "country": "US",
            "region": "California",
            "city": "San Jose",
            "org": "AS13335 Cloudflare, Inc.",
            "timezone": "America/Los_Angeles",
            "loc": "37.3394,-121.8950",
        }

        mock_session = MagicMock()
        mock_session.get.side_effect = [fail_resp, ok_resp]
        client = NetworkInfoClient(session=mock_session)

        info = client.lookup("1.1.1.1")
        self.assertEqual(info.source_api, "ipinfo.io")
        self.assertEqual(info.asn, "AS13335")
        self.assertEqual(info.isp, "Cloudflare, Inc.")

    def test_detect_public_ip(self):
        mock_resp = MagicMock()
        mock_resp.raise_for_status.return_value = None
        mock_resp.json.return_value = {"ip": "203.0.113.42"}
        mock_session = MagicMock()
        mock_session.get.return_value = mock_resp

        client = NetworkInfoClient(session=mock_session)
        self.assertEqual(client.detect_public_ip(), "203.0.113.42")


class TestFormatterAndExporter(unittest.TestCase):
    """Tests for console formatting, JSON/CSV export, and CLI execution."""

    def setUp(self):
        self.sample = NetworkInfo(
            ip="8.8.8.8",
            version=4,
            scope="Public / Global",
            country="United States",
            country_code="US",
            region="California",
            city="Mountain View",
            isp="Google LLC",
            asn="AS15169",
            timezone="America/Los_Angeles",
            latitude=37.4056,
            longitude=-122.0775,
            reverse_pointer="8.8.8.8.in-addr.arpa",
            exploded="8.8.8.8",
            source_api="ipapi.co",
            queried_at_utc="2026-12-15T20:00:00Z",
        )

    def test_format_outputs_contain_key_fields(self):
        card = format_detail_card(self.sample, use_color=False)
        self.assertIn("8.8.8.8", card)
        self.assertIn("AS15169", card)
        self.assertIn("Mountain View", card)

        tbl = format_summary_table([self.sample], use_color=False)
        self.assertIn("IPv4", tbl)
        self.assertIn("Google LLC", tbl)

        cidr_card = format_cidr_card(analyze_cidr("192.168.1.0/24"), use_color=False)
        self.assertIn("255.255.255.0", cidr_card)

    def test_export_json_and_csv(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            json_path = os.path.join(tmpdir, "out.json")
            csv_path = os.path.join(tmpdir, "out.csv")

            export_json([self.sample], json_path)
            export_csv([self.sample], csv_path)

            with open(json_path, encoding="utf-8") as fh:
                data = json.load(fh)
            self.assertEqual(data["count"], 1)
            self.assertEqual(data["results"][0]["ip"], "8.8.8.8")

            with open(csv_path, encoding="utf-8-sig") as fh:
                rows = list(csv.DictReader(fh))
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["asn"], "AS15169")

    def test_cli_offline_local_mode(self):
        code = cli_main(["192.168.1.1", "2001:db8::1", "--local", "--no-color"])
        self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
