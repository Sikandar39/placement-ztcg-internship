# Branch Protection Recommendations (`main`)

To enforce repository hygiene and prevent accidental secret leaks or unreviewed changes on `placement-ztcg-internship`, apply the following GitHub Branch Protection Rule (or Ruleset) to `main`.

## Recommended Settings

| Setting | Value | Rationale |
|---|---|---|
| **Require a pull request before merging** | Enabled (1 approving review) | Prevents direct pushes to `main` and ensures peer/self-review via PR. |
| **Dismiss stale pull request approvals when new commits are pushed** | Enabled | Ensures reviewed diffs cannot be bypassed by later commits. |
| **Require status checks to pass before merging** | Enabled (`Gitleaks Secret Scan`) | Blocks merge if any secret, `.env`, PEM key, or bearer token is detected. |
| **Require branches to be up to date before merging** | Enabled | Avoids unverified merge interactions against the latest `main`. |
| **Require conversation resolution before merging** | Enabled | Guarantees all security review comments are addressed. |
| **Require linear history** | Enabled (Squash or Rebase merge) | Keeps audit history clean and easy to revert. |
| **Require signed commits** | Recommended | Verifies commit authorship via GPG/SSH signing. |
| **Do not allow bypassing the above settings** | Enabled | Applies protections uniformly, including to repo admins. |
| **Allow force pushes** | Disabled | Protects commit history and secret-scan audit trail. |
| **Allow deletions** | Disabled | Prevents accidental deletion of `main`. |

## Quick Setup via GitHub CLI (`gh`)

Replace `<OWNER>` with your GitHub username or organization:

```bash
gh api \
  --method PUT \
  -H "Accept: application/vnd.github+json" \
  /repos/<OWNER>/placement-ztcg-internship/branches/main/protection \
  -f required_status_checks[strict]=true \
  -f required_status_checks[contexts][]=Gitleaks\ Secret\ Scan \
  -F enforce_admins=true \
  -F required_pull_request_reviews[dismiss_stale_reviews]=true \
  -F required_pull_request_reviews[required_approving_review_count]=1 \
  -F restrictions=null \
  -F required_linear_history=true \
  -F allow_force_pushes=false \
  -F allow_deletions=false
```

## Enable GitHub Native Secret Scanning (Recommended)

In **Settings → Code security and analysis**:
- Enable **Secret scanning**
- Enable **Push protection** (blocks pushes containing recognized provider tokens at the GitHub edge)
- Enable **Dependabot alerts** and **Dependabot security updates**
