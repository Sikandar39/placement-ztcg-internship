# STRIDE Threat Model — Placement SaaS Platform

**Scope:** Authentication, Resume File Uploads, Employer Tenant Isolation, and Ed25519 Certificate Signing.
**Standard:** OWASP ASVS v4.0 (Level 2 baseline; Level 3 for key custody).

## 1. Architecture, Data Flow & Trust Boundaries

- **TB1 (Public → Edge/Auth):** Unauthenticated internet clients calling login, signup, and certificate verification endpoints through WAF/API Gateway.
- **TB2 (Authenticated → App/API):** Logged-in candidates and employers sending JWTs and uploading resume files to API services and isolated object storage.
- **TB3 (Admin/Employer → Tenant Data):** Privileged employer/admin requests crossing into multi-tenant PostgreSQL tables and audit logs.
- **TB4 (App Service → Key-Custody/KMS):** Internal certificate service requesting Ed25519 signatures from a KMS/HSM boundary without direct key export.

```mermaid
flowchart LR
  U["Public Client"] -->|"TB1: TLS 1.3 / WAF"| GW["API Gateway & Auth"]
  GW -->|"TB2: Verified JWT"| API["Core API Service"]
  API -->|"TB2: Presigned PUT"| OBJ["Sandboxed Resume Bucket"]
  OBJ -->|"AV + Magic-Byte Scan"| SCAN["Async Parser Worker"]
  API -->|"TB3: RLS Tenant Context"| DB[("Multi-Tenant PostgreSQL")]
  API -->|"TB3: Append-Only"| LOG[("Immutable Audit Log")]
  API -->|"TB4: mTLS Sign Request"| KMS["Ed25519 KMS / HSM"]