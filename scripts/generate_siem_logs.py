#!/usr/bin/env python3
"""Deterministic synthetic SIEM auth/API telemetry generator.

Generates realistic JSONL security events covering:
  - Normal baseline traffic (successful logins, API CRUD, token refreshes)
  - Authentication failures (brute-force bursts, bad MFA, expired tokens)
  - IDOR / BOLA probes (sequential ID enumeration, cross-tenant access attempts)

All IP addresses use RFC 5737 TEST-NET ranges (192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24) and all domains use RFC 2606 reserved names (example.com) so
output is strictly safe for isolated security lab environments.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

DEFAULT_SEED = 42
DEFAULT_COUNT = 250
DEFAULT_START_TIME = "2026-01-15T08:00:00Z"

# RFC 5737 TEST-NET ranges (safe documentation IPs)
NORMAL_IPS = [
    "192.0.2.10",
    "192.0.2.14",
    "192.0.2.21",
    "192.0.2.35",
    "192.0.2.48",
    "198.51.100.12",
    "198.51.100.19",
    "198.51.100.44",
]

SUSPICIOUS_AUTH_IPS = [
    "203.0.113.66",
    "203.0.113.77",
    "203.0.113.108",
]

IDOR_PROBE_IPS = [
    "198.51.100.201",
    "203.0.113.155",
]

USERS = [
    {"user_id": "usr_1001", "email": "alice@example.com", "tenant_id": "tnt_alpha", "role": "analyst"},
    {"user_id": "usr_1002", "email": "bob@example.com", "tenant_id": "tnt_alpha", "role": "engineer"},
    {"user_id": "usr_1003", "email": "carol@example.com", "tenant_id": "tnt_beta", "role": "admin"},
    {"user_id": "usr_1004", "email": "dave@example.com", "tenant_id": "tnt_beta", "role": "viewer"},
    {"user_id": "usr_1005", "email": "eve.lab@example.com", "tenant_id": "tnt_gamma", "role": "contractor"},
]

NORMAL_USER_AGENTS = [
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/537.36 Chrome/131.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Gecko/20100101 Firefox/133.0",
    "ztcg-cli/1.4.2 (linux; x86_64)",
]

SCANNER_USER_AGENTS = [
    "python-requests/2.32.3",
    "curl/8.10.1",
    "Mozilla/5.0 (compatible; LabProbe/1.0)",
]


def _make_event_id(rng: random.Random, index: int) -> str:
    raw = f"{index}:{rng.getrandbits(64)}".encode("utf-8")
    return "evt_" + hashlib.sha256(raw).hexdigest()[:16]


def _iso_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _build_normal_event(
    rng: random.Random,
    ts: datetime,
    index: int,
) -> dict[str, Any]:
    user = rng.choice(USERS)
    ip = rng.choice(NORMAL_IPS)
    ua = rng.choice(NORMAL_USER_AGENTS)
    action = rng.choices(
        ["auth.login.success", "api.request.read", "api.request.write", "auth.token.refresh"],
        weights=[0.20, 0.50, 0.15, 0.15],
        k=1,
    )[0]

    if action == "auth.login.success":
        method, path, status = "POST", "/api/v1/auth/login", 200
        reason = "mfa_verified"
    elif action == "auth.token.refresh":
        method, path, status = "POST", "/api/v1/auth/refresh", 200
        reason = "valid_refresh_token"
    elif action == "api.request.write":
        method = rng.choice(["POST", "PATCH"])
        path = rng.choice([f"/api/v1/users/{user['user_id']}/settings", "/api/v1/reports"])
        status = 200 if method == "PATCH" else 201
        reason = "authorized"
    else:
        method = "GET"
        path = rng.choice([
            f"/api/v1/users/{user['user_id']}/profile",
            f"/api/v1/tenants/{user['tenant_id']}/summary",
            "/api/v1/health",
        ])
        status = 200
        reason = "authorized"

    return {
        "event_id": _make_event_id(rng, index),
        "timestamp": _iso_utc(ts),
        "source_env": "synthetic-lab",
        "event_category": "authentication" if action.startswith("auth.") else "api_access",
        "event_type": action,
        "outcome": "success",
        "severity": "info",
        "http_method": method,
        "http_path": path,
        "http_status": status,
        "latency_ms": rng.randint(18, 165),
        "src_ip": ip,
        "user_agent": ua,
        "user_id": user["user_id"],
        "username": user["email"],
        "tenant_id": user["tenant_id"],
        "target_tenant_id": user["tenant_id"],
        "reason": reason,
        "mitre_technique": None,
        "rule_tags": ["baseline"],
    }


def _build_auth_failure_event(
    rng: random.Random,
    ts: datetime,
    index: int,
    burst_ip: str | None = None,
    burst_user: dict[str, str] | None = None,
) -> dict[str, Any]:
    target = burst_user or rng.choice(USERS)
    ip = burst_ip or rng.choice(SUSPICIOUS_AUTH_IPS)
    failure_kind = rng.choices(
        ["invalid_password", "invalid_mfa", "expired_bearer_token", "account_locked"],
        weights=[0.50, 0.20, 0.20, 0.10],
        k=1,
    )[0]

    if failure_kind == "expired_bearer_token":
        method, path, status = "GET", f"/api/v1/users/{target['user_id']}/profile", 401
        event_type = "api.auth.token_invalid"
        severity = "medium"
        mitre = "T1550.001"
        tags = ["auth_failure", "token_error"]
    elif failure_kind == "account_locked":
        method, path, status = "POST", "/api/v1/auth/login", 423
        event_type = "auth.login.locked"
        severity = "high"
        mitre = "T1110.001"
        tags = ["auth_failure", "brute_force", "lockout"]
    elif failure_kind == "invalid_mfa":
        method, path, status = "POST", "/api/v1/auth/mfa/verify", 401
        event_type = "auth.mfa.failure"
        severity = "high"
        mitre = "T1110.003"
        tags = ["auth_failure", "mfa_failure"]
    else:
        method, path, status = "POST", "/api/v1/auth/login", 401
        event_type = "auth.login.failure"
        severity = "medium"
        mitre = "T1110.001"
        tags = ["auth_failure", "credential_stuffing"]

    return {
        "event_id": _make_event_id(rng, index),
        "timestamp": _iso_utc(ts),
        "source_env": "synthetic-lab",
        "event_category": "authentication",
        "event_type": event_type,
        "outcome": "failure",
        "severity": severity,
        "http_method": method,
        "http_path": path,
        "http_status": status,
        "latency_ms": rng.randint(45, 290),
        "src_ip": ip,
        "user_agent": rng.choice(SCANNER_USER_AGENTS),
        "user_id": target["user_id"],
        "username": target["email"],
        "tenant_id": target["tenant_id"],
        "target_tenant_id": target["tenant_id"],
        "reason": failure_kind,
        "mitre_technique": mitre,
        "rule_tags": tags,
    }


def _build_idor_probe_event(
    rng: random.Random,
    ts: datetime,
    index: int,
    actor: dict[str, str],
    ip: str,
    target_object_id: int,
) -> dict[str, Any]:
    other_tenants = [u["tenant_id"] for u in USERS if u["tenant_id"] != actor["tenant_id"]]
    target_tenant = rng.choice(other_tenants)
    resource = rng.choice(["invoices", "orders", "documents", "users"])
    if resource == "users":
        path = f"/api/v1/users/usr_{target_object_id}/profile"
    else:
        path = f"/api/v1/{resource}/{target_object_id}?tenant_id={target_tenant}"

    status = rng.choices([403, 404], weights=[0.75, 0.25], k=1)[0]
    reason = "object_ownership_mismatch" if status == 403 else "object_not_accessible"

    return {
        "event_id": _make_event_id(rng, index),
        "timestamp": _iso_utc(ts),
        "source_env": "synthetic-lab",
        "event_category": "authorization",
        "event_type": "api.access.idor_probe",
        "outcome": "blocked",
        "severity": "high",
        "http_method": "GET",
        "http_path": path,
        "http_status": status,
        "latency_ms": rng.randint(25, 130),
        "src_ip": ip,
        "user_agent": rng.choice(SCANNER_USER_AGENTS),
        "user_id": actor["user_id"],
        "username": actor["email"],
        "tenant_id": actor["tenant_id"],
        "target_tenant_id": target_tenant,
        "reason": reason,
        "mitre_technique": "T1087",
        "rule_tags": ["idor_probe", "bola", "cross_tenant"],
    }


def generate_events(
    count: int = DEFAULT_COUNT,
    seed: int = DEFAULT_SEED,
    start_time: str = DEFAULT_START_TIME,
) -> list[dict[str, Any]]:
    """Return a deterministic list of synthetic SIEM event dictionaries."""
    if count < 10:
        raise ValueError("count must be at least 10 to include all telemetry categories")

    rng = random.Random(seed)
    current_ts = datetime.fromisoformat(start_time.replace("Z", "+00:00"))

    # Reserve ~65% baseline, ~20% auth failures, ~15% IDOR probes
    auth_fail_count = max(2, round(count * 0.20))
    idor_count = max(2, round(count * 0.15))
    normal_count = count - auth_fail_count - idor_count

    events: list[dict[str, Any]] = []
    idx = 0

    # Schedule realistic brute-force burst and sequential IDOR enumeration
    burst_ip = SUSPICIOUS_AUTH_IPS[0]
    burst_user = USERS[0]
    idor_actor = USERS[-1]
    idor_ip = IDOR_PROBE_IPS[0]
    idor_object_seq = 1000

    # Interleave event types deterministically across the timeline
    schedule = (
        ["normal"] * normal_count
        + ["auth_failure"] * auth_fail_count
        + ["idor_probe"] * idor_count
    )
    rng.shuffle(schedule)

    # Sort IDOR probe IDs sequentially so enumeration detectors can spot them
    for kind in schedule:
        current_ts += timedelta(seconds=rng.randint(2, 18))
        if kind == "normal":
            events.append(_build_normal_event(rng, current_ts, idx))
        elif kind == "auth_failure":
            use_burst = rng.random() < 0.65
            events.append(
                _build_auth_failure_event(
                    rng,
                    current_ts,
                    idx,
                    burst_ip=burst_ip if use_burst else None,
                    burst_user=burst_user if use_burst else None,
                )
            )
        else:
            idor_object_seq += 1
            events.append(
                _build_idor_probe_event(
                    rng,
                    current_ts,
                    idx,
                    actor=idor_actor,
                    ip=idor_ip,
                    target_object_id=idor_object_seq,
                )
            )
        idx += 1

    return events


def write_jsonl(events: list[dict[str, Any]], output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8", newline="\n") as handle:
        for event in events:
            handle.write(json.dumps(event, sort_keys=True) + "\n")


def summarize(events: list[dict[str, Any]]) -> dict[str, Any]:
    counts: dict[str, int] = {}
    for event in events:
        cat = event["event_category"]
        counts[cat] = counts.get(cat, 0) + 1
    return {
        "total_events": len(events),
        "by_category": dict(sorted(counts.items())),
        "auth_failures": sum(1 for e in events if "auth_failure" in e["rule_tags"]),
        "idor_probes": sum(1 for e in events if "idor_probe" in e["rule_tags"]),
        "baseline": sum(1 for e in events if "baseline" in e["rule_tags"]),
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate deterministic synthetic SIEM auth/API telemetry in JSONL format."
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("data/siem_auth_api_events.jsonl"),
        help="Output JSONL file path (default: data/siem_auth_api_events.jsonl)",
    )
    parser.add_argument(
        "--count",
        type=int,
        default=DEFAULT_COUNT,
        help=f"Number of events to generate (default: {DEFAULT_COUNT})",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=DEFAULT_SEED,
        help=f"Deterministic PRNG seed (default: {DEFAULT_SEED})",
    )
    parser.add_argument(
        "--start-time",
        type=str,
        default=DEFAULT_START_TIME,
        help=f"ISO-8601 UTC start timestamp (default: {DEFAULT_START_TIME})",
    )
    args = parser.parse_args()

    events = generate_events(count=args.count, seed=args.seed, start_time=args.start_time)
    write_jsonl(events, args.output)

    digest = hashlib.sha256(args.output.read_bytes()).hexdigest()
    summary = summarize(events)
    print(json.dumps({"output": str(args.output), "sha256": digest, **summary}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
