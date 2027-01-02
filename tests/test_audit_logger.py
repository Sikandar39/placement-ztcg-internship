#!/usr/bin/env python3
"""Tamper-detection and PII-redaction tests for HashChainedAuditLogger."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import audit_logger as al  # noqa: E402


class TestAuditLogger(unittest.TestCase):
    def _build_five_rows(self, log_path: Path) -> None:
        logger = al.HashChainedAuditLogger(log_path)
        for i in range(1, 6):
            logger.append(
                event_type="cert.issued",
                actor_id="admin_01",
                target_id=f"cert_00{i}",
                metadata={"kid": "pk-ed25519-2027-01", "attempt": i},
                timestamp=f"2027-01-02T12:00:0{i}Z",
            )

    def test_valid_chain_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "audit.jsonl"
            self._build_five_rows(log_path)
            ok, failed_seq, msg = al.verify_chain(log_path)
            self.assertTrue(ok, msg)
            self.assertIsNone(failed_seq)

    def test_one_char_mutation_in_row_3_detected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "audit.jsonl"
            self._build_five_rows(log_path)
            lines = log_path.read_text(encoding="utf-8").splitlines()
            row3 = json.loads(lines[2])
            row3["target_id"] = "cert_009"  # Mutate 1 character in row #3
            lines[2] = al.canonical_json(row3)
            log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

            ok, failed_seq, msg = al.verify_chain(log_path)
            self.assertFalse(ok)
            self.assertEqual(failed_seq, 3)
            self.assertIn("row #3", msg)

    def test_deleted_row_detected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "audit.jsonl"
            self._build_five_rows(log_path)
            lines = log_path.read_text(encoding="utf-8").splitlines()
            del lines[1]  # Delete row #2
            log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

            ok, failed_seq, _ = al.verify_chain(log_path)
            self.assertFalse(ok)
            self.assertEqual(failed_seq, 2)

    def test_reordered_rows_detected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "audit.jsonl"
            self._build_five_rows(log_path)
            lines = log_path.read_text(encoding="utf-8").splitlines()
            lines[1], lines[2] = lines[2], lines[1]
            log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

            ok, failed_seq, _ = al.verify_chain(log_path)
            self.assertFalse(ok)
            self.assertEqual(failed_seq, 2)

    def test_pii_and_secrets_redacted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "audit.jsonl"
            logger = al.HashChainedAuditLogger(log_path)
            record = logger.append(
                event_type="auth.admin.login",
                actor_id="admin_01",
                target_id="session_9",
                metadata={
                    "password": "SuperSecretValue123!",
                    "cookie": "sid=abc123",
                    "private_key": "fake-key-material",
                    "note": "Authorization: " + "Bea" + "rer " + "exampletoken" + "value987654321",
                },
            )
            serialized = json.dumps(record)
            self.assertNotIn("SuperSecretValue123!", serialized)
            self.assertNotIn("sid=abc123", serialized)
            self.assertNotIn("fake-key-material", serialized)
            self.assertNotIn("exampletokenvalue987654321", serialized)
            self.assertEqual(record["metadata"]["password"], "[REDACTED]")
            self.assertEqual(record["metadata"]["cookie"], "[REDACTED]")
            self.assertEqual(record["metadata"]["private_key"], "[REDACTED]")


if __name__ == "__main__":
    unittest.main()
