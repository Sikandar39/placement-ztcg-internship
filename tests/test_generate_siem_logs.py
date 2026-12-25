#!/usr/bin/env python3
"""Unit tests for the deterministic synthetic SIEM log generator."""

from __future__ import annotations

import ipaddress
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import generate_siem_logs as gen  # noqa: E402

REQUIRED_FIELDS = {
    "event_id",
    "timestamp",
    "source_env",
    "event_category",
    "event_type",
    "outcome",
    "severity",
    "http_method",
    "http_path",
    "http_status",
    "latency_ms",
    "src_ip",
    "user_agent",
    "user_id",
    "username",
    "tenant_id",
    "target_tenant_id",
    "reason",
    "mitre_technique",
    "rule_tags",
}

RFC5737_NETS = [
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
]


class TestSiemLogGenerator(unittest.TestCase):
    def test_determinism_same_seed(self) -> None:
        first = gen.generate_events(count=120, seed=99)
        second = gen.generate_events(count=120, seed=99)
        self.assertEqual(first, second)

    def test_different_seed_differs(self) -> None:
        first = gen.generate_events(count=50, seed=1)
        second = gen.generate_events(count=50, seed=2)
        self.assertNotEqual(first, second)

    def test_schema_and_rfc5737_safety(self) -> None:
        events = gen.generate_events(count=100, seed=42)
        for event in events:
            self.assertEqual(set(event.keys()), REQUIRED_FIELDS)
            self.assertEqual(event["source_env"], "synthetic-lab")
            ip = ipaddress.ip_address(event["src_ip"])
            self.assertTrue(
                any(ip in net for net in RFC5737_NETS),
                f"IP {ip} is outside RFC 5737 documentation ranges",
            )
            self.assertTrue(event["username"].endswith("@example.com"))

    def test_contains_all_required_telemetry_types(self) -> None:
        events = gen.generate_events(count=200, seed=42)
        summary = gen.summarize(events)
        self.assertGreater(summary["baseline"], 0)
        self.assertGreater(summary["auth_failures"], 0)
        self.assertGreater(summary["idor_probes"], 0)

    def test_idor_probes_are_cross_tenant_and_blocked(self) -> None:
        events = gen.generate_events(count=150, seed=42)
        idor_events = [e for e in events if "idor_probe" in e["rule_tags"]]
        self.assertGreater(len(idor_events), 0)
        for event in idor_events:
            self.assertEqual(event["outcome"], "blocked")
            self.assertIn(event["http_status"], {403, 404})
            self.assertNotEqual(event["tenant_id"], event["target_tenant_id"])

    def test_minimum_count_validation(self) -> None:
        with self.assertRaises(ValueError):
            gen.generate_events(count=5)


if __name__ == "__main__":
    unittest.main()
