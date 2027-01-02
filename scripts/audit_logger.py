#!/usr/bin/env python3
"""Append-only SHA-256 hash-chained security audit logger and verifier."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64

SENSITIVE_KEY_RE = re.compile(
    r"(?i)(password|passwd|pwd|secret|token|cookie|set-cookie|authorization|"
    r"private_key|api_key|session_id|session|credential|ssn)"
)

SENSITIVE_VALUE_PATTERNS = [
    re.compile(r"-----BEGIN (?:RSA |DSA |EC |OPENSSH )?PRIVATE KEY-----.*?-----END (?:RSA |DSA |EC |OPENSSH )?PRIVATE KEY-----", re.DOTALL),
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9\-._~+/]+=*"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
]


def sanitize_value(value: Any) -> Any:
    """Recursively redact sensitive keys and credential patterns before logging."""
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for k, v in value.items():
            if SENSITIVE_KEY_RE.search(str(k)):
                cleaned[str(k)] = "[REDACTED]"
            else:
                cleaned[str(k)] = sanitize_value(v)
        return cleaned
    if isinstance(value, list):
        return [sanitize_value(item) for item in value]
    if isinstance(value, str):
        text = value
        for pattern in SENSITIVE_VALUE_PATTERNS:
            text = pattern.sub("[REDACTED]", text)
        return text
    return value


def canonical_json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def compute_entry_hash(prev_hash: str, payload: dict[str, Any]) -> str:
    digest_input = f"{prev_hash}:{canonical_json(payload)}".encode("utf-8")
    return hashlib.sha256(digest_input).hexdigest()


class HashChainedAuditLogger:
    def __init__(self, log_path: Path) -> None:
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)

    def _tail_state(self) -> tuple[int, str]:
        if not self.log_path.exists():
            return 0, GENESIS_HASH
        lines = [line for line in self.log_path.read_text(encoding="utf-8").splitlines() if line.strip()]
        if not lines:
            return 0, GENESIS_HASH
        last = json.loads(lines[-1])
        return int(last["seq"]), str(last["entry_hash"])

    def append(
        self,
        event_type: str,
        actor_id: str,
        target_id: str,
        metadata: dict[str, Any] | None = None,
        timestamp: str | None = None,
    ) -> dict[str, Any]:
        last_seq, prev_hash = self._tail_state()
        ts = timestamp or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        payload = {
            "seq": last_seq + 1,
            "timestamp": ts,
            "event_type": event_type,
            "actor_id": actor_id,
            "target_id": target_id,
            "metadata": sanitize_value(metadata or {}),
        }
        entry_hash = compute_entry_hash(prev_hash, payload)
        record = {**payload, "prev_hash": prev_hash, "entry_hash": entry_hash}

        with self.log_path.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(canonical_json(record) + "\n")
        return record


def verify_chain(log_path: Path) -> tuple[bool, int | None, str]:
    """Verify full SHA-256 chain integrity. Returns (ok, failed_seq, message)."""
    path = Path(log_path)
    if not path.exists():
        return False, None, f"Audit log not found: {path}"

    expected_prev = GENESIS_HASH
    expected_seq = 1
    row_count = 0

    for line_no, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not raw.strip():
            continue
        try:
            record = json.loads(raw)
        except json.JSONDecodeError as exc:
            return False, line_no, f"Corrupt JSON at row #{line_no}: {exc}"

        seq = record.get("seq")
        if seq != expected_seq:
            return False, expected_seq, f"Sequence mismatch at row #{line_no}: expected seq {expected_seq}, got {seq}"

        if record.get("prev_hash") != expected_prev:
            return False, seq, f"Broken prev_hash link at row #{seq}"

        payload = {
            "seq": record["seq"],
            "timestamp": record["timestamp"],
            "event_type": record["event_type"],
            "actor_id": record["actor_id"],
            "target_id": record["target_id"],
            "metadata": record["metadata"],
        }
        recomputed = compute_entry_hash(expected_prev, payload)
        if record.get("entry_hash") != recomputed:
            return False, seq, f"Tampered payload detected at row #{seq}: hash mismatch"

        expected_prev = recomputed
        expected_seq += 1
        row_count += 1

    return True, None, f"OK: verified {row_count} chained audit rows."


def main() -> int:
    parser = argparse.ArgumentParser(description="Append-only SHA-256 hash-chained audit logger & verifier.")
    parser.add_argument("log_file", type=Path, help="Path to JSONL audit log file")
    parser.add_argument("--verify", action="store_true", help="Verify chain integrity")
    parser.add_argument("--demo", action="store_true", help="Append 5 sample admin/credential events")
    args = parser.parse_args()

    if args.demo:
        logger = HashChainedAuditLogger(args.log_file)
        samples = [
            ("auth.admin.login", "admin_01", "session_101", {"ip": "192.0.2.10", "password": "must-never-log"}),
            ("cert.issued", "mentor_02", "cert_9001", {"kid": "pk-ed25519-2027-01"}),
            ("role.updated", "admin_01", "usr_1004", {"from": "viewer", "to": "analyst"}),
            ("cert.revoked", "admin_01", "cert_8802", {"reason": "key_compromise_window"}),
            ("policy.updated", "admin_01", "jwks_registry", {"ttl_sec": 300}),
        ]
        for event_type, actor, target, meta in samples:
            logger.append(event_type, actor, target, meta)
        print(f"Appended {len(samples)} sample events to {args.log_file}")

    if args.verify or not args.demo:
        ok, failed_seq, msg = verify_chain(args.log_file)
        print(msg)
        return 0 if ok else 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
