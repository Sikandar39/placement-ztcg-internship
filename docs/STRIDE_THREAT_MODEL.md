# STRIDE Threat Model — Placement SaaS Platform

**Scope:** Authentication, Resume File Uploads, Employer Tenant Isolation, and Ed25519 Certificate Signing.
**Standard:** OWASP ASVS v4.0 (Level 2 baseline; Level 3 for key custody).

## 1. Architecture, Data Flow & Trust Boundaries

- **TB1 (Public → Edge/Auth):** Unauthenticated internet clients calling login, signup, and certificate verification endpoints through WAF/API Gateway.
- **TB2 (Authenticated → App/API):** Logged-in candidates and employers sending JWTs and uploading resume files to API services and isolated object storage.
- **TB3 (Admin/Employer → Tenant Data):** Privileged employer/admin requests crossing into multi-tenant PostgreSQL tables and audit logs.
- **TB4 (App Service → Key-Custody/KMS):** Internal certificate service requesting Ed25519 signatures using `openbadges_ed25519.key` isolated inside a KMS/HSM boundary without direct key export.

```mermaid
flowchart LR
  U["Public Client"] -->|"TB1: TLS 1.3 / WAF"| GW["API Gateway & Auth"]
  GW -->|"TB2: Verified JWT"| API["Core API Service"]
  API -->|"TB2: Presigned PUT"| OBJ["Sandboxed Resume Bucket"]
  OBJ -->|"AV + Magic-Byte Scan"| SCAN["Async Parser Worker"]
  API -->|"TB3: RLS Tenant Context"| DB[("Multi-Tenant PostgreSQL")]
  API -->|"TB3: Append-Only"| LOG[("Immutable Audit Log")]
  API -->|"TB4: mTLS Sign Request"| KMS["Ed25519 KMS / HSM"]
```

## 2. Severity & Risk Prioritization Matrix

Risk score = **Likelihood (1–3) × Impact (1–3)**

| Priority | Score | Risk Level | Response SLA | Example Threats |
|---|---|---|---|---|
| **P0** | 9 | Critical | ≤ 24h fix / block release | Ed25519 key theft, cross-tenant IDOR, admin privilege escalation |
| **P1** | 6 | High | ≤ 7 days | Token replay, polyglot resume upload, weak/missing RLS |
| **P2** | 3–4 | Medium | ≤ 30 days | Auth brute-force flood, parser CPU exhaustion, missing non-critical audit fields |

## 3. STRIDE Threat Register (12 Threats)

| ID | Category | Feature | Boundary | Threat Scenario | L | I | Priority | OWASP ASVS Mitigation & Verifiable Control |
|---|---|---|---|---|---|---|---|---|
| **T-01** | Spoofing | Authentication | TB1 | **JWT/Access Token Replay:** Attacker steals a bearer token via XSS or logs and replays it until expiry. | 2 | 3 | **P1** | Short-lived access tokens (`15 min`), rotating refresh tokens with reuse detection, `HttpOnly; Secure; SameSite=Lax` cookies, and logout denylist (`ASVS V3.5`). Verify with integration test asserting old refresh token returns `401`. |
| **T-02** | Spoofing | Authentication | TB1 | **Credential Stuffing / Account Takeover:** Automated bot replays breached email/password pairs against `/api/v1/auth/login`. | 3 | 2 | **P1** | Argon2id (`m=64MiB, t=3, p=1`), mandatory MFA for employer/admin accounts, and IP + account rate limiting (`5 fails / 15 min`) (`ASVS V2.2, V2.4`). Verify with load test confirming `429` after threshold. |
| **T-03** | Tampering | Resume Uploads | TB2 | **Polyglot File Upload:** Attacker uploads a PDF/HTML or PDF/JS polyglot file bypassing extension checks to execute script when opened. | 2 | 3 | **P1** | Check magic bytes (`%PDF-`), enforce strict allowlist (`.pdf`, `.docx`), strip metadata/active content, serve from separate cookie-less domain with `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff` (`ASVS V12.1–V12.4`). Verify with polyglot fixture test rejected at upload. |
| **T-04** | Tampering | Cert Signing | TB4 | **Certificate Payload Tampering:** Attacker alters recipient name, course title, or issue date before or after signing. | 2 | 3 | **P1** | Canonicalize JSON payload (RFC 8785) before Ed25519 signing, include `kid` + `issued_at` + `cert_id`, and verify signature strictly on verification endpoint (`ASVS V6.2`). Verify unit test where 1-byte payload change fails verification. |
| **T-05** | Repudiation | Cert Signing | TB4 | **Disputed Certificate Issuance:** An operator denies issuing a fraudulent certificate because logs only record HTTP status. | 2 | 2 | **P2** | Write immutable, append-only audit log (WORM/S3 Object Lock) containing `actor_id`, `cert_id`, `payload_sha256`, `kid`, timestamp, and source IP (`ASVS V7.1, V7.4`). Verify log deletion returns `403` even for app role. |
| **T-06** | Repudiation | Tenant Isolation | TB3 | **Unattributed Admin Access:** Support/employer admin exports candidate resumes and deletes audit rows to hide activity. | 1 | 3 | **P2** | Separate DB role with `INSERT`-only rights on `audit_events` plus daily hash-chaining to external SIEM (`ASVS V7.3`). Verify `DELETE FROM audit_events` fails with permission error. |
| **T-07** | Information Disclosure | Tenant Isolation | TB3 | **Cross-Tenant IDOR:** Employer A modifies `GET /api/v1/applications/1042` to read Employer B's candidate resumes. | 3 | 3 | **P0** | Enforce PostgreSQL Row-Level Security (`tenant_id = current_setting('app.tenant_id')`) plus server-side ownership checks and UUIDv4/ULID IDs instead of sequential integers (`ASVS V4.1, V4.2`). Verify automated cross-tenant test returns `403`/`404`. |
| **T-08** | Information Disclosure | Resume Uploads | TB2 | **Publicly Guessable Bucket URLs:** Resumes stored with predictable object keys in a misconfigured bucket expose PII. | 2 | 3 | **P1** | Block all public bucket access, encrypt with KMS SSE-KMS, generate UUID object keys, and issue short-lived presigned GET URLs (`<= 5 min`) only after tenant authz check (`ASVS V12.4, V8.3`). Verify unauthenticated GET returns `403`. |
| **T-09** | Denial of Service | Resume Uploads | TB2 | **Decompression / PDF Zip Bomb:** Attacker uploads a 2 MB crafted `.docx` or PDF that expands to >1 GB in parser memory and crashes workers. | 2 | 2 | **P2** | Hard upload cap (`5 MB`), stream parsing inside isolated non-root container with `512 MB` RAM / `10s` CPU timeout, and queue depth limits (`ASVS V12.1`). Verify oversized/bomb fixture fails safely without worker restart. |
| **T-10** | Denial of Service | Authentication | TB1 | **Argon2id CPU Exhaustion:** Distributed flood hits `/login` causing expensive password hashing to starve API threads. | 2 | 2 | **P2** | Edge WAF rate limiting, progressive backoff/CAPTCHA after repeated misses, and dedicated bounded worker pool (`max_concurrency`) for hashing (`ASVS V2.2, V11.1`). Verify p95 latency stays `< 400ms` for healthy traffic under flood. |
| **T-11** | Elevation of Privilege | Cert Signing | TB4 | **`openbadges_ed25519.key` Theft:** Attacker reads a hardcoded, env-stored, or disk-exposed `openbadges_ed25519.key` via SSRF/repo leak and forges arbitrary valid certificates. | 3 | 3 | **P0** | Store private key strictly inside non-exportable KMS/HSM (never in Git, `.env`, or container disk), authenticate signer via mTLS + workload identity, enforce 180-day key rotation with `kid` versioning and CRL/revocation list (`ASVS V6.4`). Verify Gitleaks CI + IAM policy denying `ExportKey`. |
| **T-12** | Elevation of Privilege | Tenant Isolation | TB3 | **Role / Tenant Claim Forgery:** Attacker tampers with JWT `role: "admin"` or `tenant_id` claim or exploits `alg: none` to escalate across tenants. | 3 | 3 | **P0** | Pin allowed algorithm (`EdDSA`/`RS256`), reject `alg: none` and unknown `kid`, derive `role` and `tenant_id` from verified server-side session/claims never from request body, and enforce default-deny RBAC middleware (`ASVS V3.5, V4.1`). Verify forged-claim test returns `401`/`403`. |

## 4. Key Engineering Trade-Offs

- **Short JWT TTL (`15 min`) vs. UX:** Reduces stolen-token replay window by >95% vs. 24h tokens, at the cost of extra refresh-token round trips and Redis/DB lookup on rotation.
- **KMS/HSM Signing vs. Local Signing Speed:** Adds ~10–30 ms per certificate signature compared to local `<1 ms` OpenSSL signing, which is acceptable for low-volume issuance because it eliminates private key extraction risk.
- **PostgreSQL RLS vs. App-Only Filtering:** Slightly complicates migrations and connection pooling (`SET LOCAL app.tenant_id` per transaction), but prevents accidental developer omissions from turning into P0 cross-tenant leaks.