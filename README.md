# placement-ztcg-internship

Isolated Security Lab repository for **Week 1 • Task 1 of 3 (Core Milestone)**. Initializes repository hygiene controls, secret-scanning guardrails, vulnerability disclosure governance, branch protection guidance, and a deterministic synthetic SIEM auth/API telemetry generator.

## Repository Contents

| Path | Purpose |
|---|---|
| `.gitignore` | Blocks accidental commits of `.env`, PEM/SSH keys, cloud credentials, bearer/JWT token dumps, and generated log files (`data/`, `*.jsonl`). |
| `.gitleaks.toml` | Extends default Gitleaks rules with custom detection for PEM private keys, HTTP `Authorization: Bearer` tokens, JWTs, `.env` secret assignments, and `sk_live_`-style API keys. |
| `.pre-commit-config.yaml` | Local pre-commit hooks running Gitleaks and private-key detection before commits leave your workstation. |
| `.github/workflows/secret-scan.yml` | GitHub Actions workflow enforcing Gitleaks scanning on every push and pull request targeting `main`. |
| `.github/BRANCH_PROTECTION.md` | Recommended `main` branch protection rules and one-command `gh api` setup script. |
| `SECURITY.md` | Vulnerability disclosure policy with scope boundaries, severity SLAs, coordinated disclosure timeline, and safe harbor terms. |
| `scripts/generate_siem_logs.py` | Zero-dependency, deterministic Python 3 generator emitting realistic baseline, auth-failure, and IDOR-probe JSONL telemetry using RFC 5737 IPs. |
| `scripts/verify_repo.py` | Verifies required files, `.gitleaks.toml` custom rules against synthetic canaries, `.gitignore` blocking, and generator determinism. |
| `tests/test_generate_siem_logs.py` | Unit test suite validating event schema, RFC 5737 IP safety, determinism, and cross-tenant IDOR probe behavior. |

## Reproducible Setup & Verification Commands

### 1. Clone & Install Pre-Commit Hooks
```bash
git clone https://github.com/<OWNER>/placement-ztcg-internship.git
cd placement-ztcg-internship

# Optional: install pre-commit to enforce secret scans locally before push
pip install pre-commit
pre-commit install
```

### 2. Generate Deterministic Synthetic SIEM Telemetry
Generates 250 events (baseline traffic, auth failures / brute-force bursts, and sequential cross-tenant IDOR probes) into `data/siem_auth_api_events.jsonl` (gitignored):
```bash
python3 scripts/generate_siem_logs.py --count 250 --seed 42 --output data/siem_auth_api_events.jsonl
```

### 3. Run Unit Tests & Hygiene Verification
```bash
python3 -m unittest discover -s tests -v
python3 scripts/verify_repo.py
```

### 4. Run Gitleaks Locally (CLI)
If `gitleaks` is installed locally:
```bash
gitleaks detect --config .gitleaks.toml --source . --verbose --redact
```

### 5. Apply Branch Protection on GitHub
See [`.github/BRANCH_PROTECTION.md`](.github/BRANCH_PROTECTION.md) for the UI checklist and `gh api` command requiring the `Gitleaks Secret Scan` status check on `main`.

## Security & Privacy Notes
- All synthetic telemetry uses RFC 5737 TEST-NET IP addresses (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and RFC 2606 reserved domains (`example.com`).
- Generated `data/*.jsonl` artifacts are excluded from Git via `.gitignore`.
- Report security issues privately using the process defined in [`SECURITY.md`](SECURITY.md).
