#!/usr/bin/env python3
"""Self-contained hygiene and secret-scanning verification script.

Checks:
  1. Required repository files exist.
  2. Custom regex rules in .gitleaks.toml catch synthetic PEM keys, bearer
     tokens, JWTs, .env secret assignments, and sk_live_ API keys.
  3. .gitignore blocks sensitive files (.env, *.pem, id_rsa, data/*.jsonl)
     when git is available.
  4. generate_siem_logs.py produces byte-for-byte identical output across runs.
"""

from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

REQUIRED_FILES = [
    ".gitignore",
    ".gitleaks.toml",
    ".pre-commit-config.yaml",
    ".github/workflows/secret-scan.yml",
    ".github/BRANCH_PROTECTION.md",
    "SECURITY.md",
    "README.md",
    "scripts/generate_siem_logs.py",
    "tests/test_generate_siem_logs.py",
]

# Synthetic canary strings built dynamically to avoid triggering scanners on this file.
CANARIES = {
    "pem-private-key": "-----BEGIN " + "RSA PRIVATE KEY-----",
    "bearer-token-header": "Authorization: " + "Bearer " + "sYntH3t1cLabTok3nAbCdEfGhIjKlMnOpQrStUvWx",
    "generic-jwt-token": ".".join(["eyJ" + "hbGciOiJIUzI1NiJ9", "eyJ" + "zdWIiOiJsYWItdGVzdCJ9", "synthetic" + "Signature123456"]),
    "dotenv-secret-assignment": "API_KEY=" + "syntheticValue987654321",
    "hardcoded-api-key-sk": "sk_live_" + "0123456789abcdefABCDEF12",
}

GITIGNORE_MUST_BLOCK = [
    ".env",
    ".env.local",
    "certs/server.pem",
    "keys/id_rsa",
    "token.json",
    "data/siem_auth_api_events.jsonl",
]


def parse_gitleaks_rules(toml_path: Path) -> dict[str, str]:
    text = toml_path.read_text(encoding="utf-8")
    rules: dict[str, str] = {}
    blocks = text.split("[[rules]]")[1:]
    for block in blocks:
        id_match = re.search(r'id\s*=\s*"([^"]+)"', block)
        rx_match = re.search(r"regex\s*=\s*'''(.*?)'''", block, re.DOTALL)
        if id_match and rx_match:
            rules[id_match.group(1)] = rx_match.group(1)
    return rules


def check_required_files() -> None:
    missing = [rel for rel in REQUIRED_FILES if not (ROOT / rel).is_file()]
    if missing:
        raise AssertionError(f"Missing required files: {missing}")
    print(f"[PASS] All {len(REQUIRED_FILES)} required repository files present.")


def check_gitleaks_regexes() -> None:
    rules = parse_gitleaks_rules(ROOT / ".gitleaks.toml")
    for rule_id, canary in CANARIES.items():
        if rule_id not in rules:
            raise AssertionError(f"Rule '{rule_id}' missing from .gitleaks.toml")
        pattern = re.compile(rules[rule_id])
        if not pattern.search(canary):
            raise AssertionError(f"Rule '{rule_id}' failed to match synthetic canary")
    print(f"[PASS] All {len(CANARIES)} custom .gitleaks.toml rules matched synthetic canaries.")


def check_gitignore() -> None:
    if not shutil.which("git"):
        print("[SKIP] git not found; skipping live `git check-ignore` check.")
        return

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        shutil.copy2(ROOT / ".gitignore", tmp_path / ".gitignore")
        subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
        for rel in GITIGNORE_MUST_BLOCK:
            result = subprocess.run(
                ["git", "check-ignore", "-q", rel],
                cwd=tmp_path,
                check=False,
            )
            if result.returncode != 0:
                raise AssertionError(f".gitignore did NOT block '{rel}'")
        # Ensure .env.example is still allowed
        example_res = subprocess.run(
            ["git", "check-ignore", "-q", ".env.example"],
            cwd=tmp_path,
            check=False,
        )
        if example_res.returncode == 0:
            raise AssertionError(".gitignore unexpectedly blocked '.env.example'")
    print(f"[PASS] .gitignore blocked {len(GITIGNORE_MUST_BLOCK)} sensitive paths and allowed .env.example.")


def check_generator_determinism() -> None:
    script = ROOT / "scripts/generate_siem_logs.py"
    with tempfile.TemporaryDirectory() as tmp:
        out1 = Path(tmp) / "run1.jsonl"
        out2 = Path(tmp) / "run2.jsonl"
        for out in (out1, out2):
            subprocess.run(
                [sys.executable, str(script), "--count", "200", "--seed", "42", "--output", str(out)],
                check=True,
                stdout=subprocess.DEVNULL,
            )
        h1 = hashlib.sha256(out1.read_bytes()).hexdigest()
        h2 = hashlib.sha256(out2.read_bytes()).hexdigest()
        if h1 != h2:
            raise AssertionError(f"Non-deterministic output: {h1} != {h2}")
    print(f"[PASS] SIEM log generator is deterministic (sha256={h1[:16]}...).")


def main() -> int:
    check_required_files()
    check_gitleaks_regexes()
    check_gitignore()
    check_generator_determinism()
    print("[OK] Repository hygiene verification completed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
