# Security Policy

## Supported Versions

This repository (`placement-ztcg-internship`) is an isolated Security Lab environment. Only the latest commit on the `main` branch and the current active milestone release are supported with security fixes.

| Branch / Release | Supported |
|---|---|
| `main` (latest) | Yes |
| Active Week Milestone Tag | Yes |
| Archived branches / older commits | No |

## Scope Boundaries

### In Scope
- Source code, scripts, and CI/CD workflows inside `placement-ztcg-internship`
- Secret-scanning rules (`.gitleaks.toml`), `.gitignore` rules, and pre-commit hooks
- Synthetic SIEM telemetry generator logic (`scripts/generate_siem_logs.py`)
- Documentation or configuration changes that could expose credentials or weaken branch protections

### Out of Scope
- Synthetic test data, intentionally simulated attack events (e.g., mock failed logins or IDOR probes in JSONL output), and RFC 5737/2606 documentation IPs and domains
- Third-party platforms (e.g., GitHub infrastructure, CI runner images)
- Automated denial-of-service (DoS), load testing, or social engineering against maintainers
- Findings lacking a reproducible proof-of-concept or concrete security impact

## Vulnerability Disclosure & Reporting Process

**Please do not open a public GitHub Issue or Pull Request for suspected security vulnerabilities or leaked credentials.**

Instead, report vulnerabilities privately through one of the following channels:
1. **GitHub Private Vulnerability Reporting (Preferred):** Use the **Security → Advisories → Report a vulnerability** form in this repository.
2. **Direct Maintainer Contact:** Email the lab security contact listed in the repository owner profile with the subject line `[SECURITY] placement-ztcg-internship - <brief summary>`.

Please include in your report:
- A clear description of the issue and affected file/line or workflow
- Severity assessment (Critical / High / Medium / Low) and potential impact
- Minimal, reproducible steps or a sanitized proof-of-concept (do **not** attach real secrets or third-party data)
- Any suggested remediation

## Response SLAs

We aim to acknowledge and remediate verified issues according to the following service-level targets:

| Severity | Initial Acknowledgment | Triage & Status Update | Target Remediation / Patch |
|---|---|---|---|
| **Critical** (e.g., exposed live credential/key) | ≤ 24 hours | ≤ 48 hours | ≤ 72 hours (immediate rotation) |
| **High** (e.g., CI bypass, broken secret scan) | ≤ 48 hours | ≤ 5 business days | ≤ 7 business days |
| **Medium** (e.g., incomplete `.gitignore` pattern) | ≤ 3 business days | ≤ 7 business days | ≤ 14 calendar days |
| **Low** (e.g., hardening suggestion, docs gap) | ≤ 5 business days | ≤ 10 business days | ≤ 30 calendar days |

## Coordinated Disclosure & Safe Harbor

- **Coordinated Disclosure:** We request that reporters keep findings confidential until a fix is deployed or **90 days** have passed since initial acknowledgment (whichever comes first), unless an earlier disclosure date is mutually agreed upon.
- **Credit:** With your permission, we will credit valid reports in the repository changelog or security advisory notes.
- **Good-Faith Safe Harbor:** Security research conducted in good faith, within the stated scope boundaries, and without accessing/exfiltrating real user data or disrupting services will be treated as authorized and welcomed by this lab.
