# SecureShip

[![Security](https://github.com/heyyprakhar/secureship/actions/workflows/security.yml/badge.svg)](https://github.com/heyyprakhar/secureship/actions/workflows/security.yml)

An AppSec portfolio project that pairs an intentionally vulnerable Flask API
with a hardened version of the same API, then proves every fix with an exploit
test and a security pipeline.

> **The `/vulnerable` app is INTENTIONALLY VULNERABLE. Education only. Never deploy.**
> All credentials in this repository are obviously fake strings such as
> `supersecret123`.

## Overview

The repository is a before/after teaching lab:

- `/vulnerable` — a Flask REST API with 12 labeled flaws (`VULN-01` … `VULN-12`).
- `/secure` — the same endpoints with matching `FIX-01` … `FIX-12` comments.
- `/tests` — 12 pytest cases; each one exploits `/vulnerable` and must fail if
  `/secure` is exploitable.
- `/terraform` — a small hardened AWS setup for private, encrypted uploads.
- `.github/workflows/security.yml` — pinned security scanners and artifact uploads.
- `/docs` — threat model, vulnerability report and raw local scan evidence.

## Architecture

```
client ──HTTPS──> Flask API (/secure)
                    │  JWT auth + RBAC + rate limit
                    ├──parameterized SQL──> SQLite (bcrypt hashes, orders)
                    ├──secure_filename────> uploads / private S3 bucket
                    ├──allowlist + no private IPs──> external HTTPS API
                    └──JSON logs──> log sink

client ──HTTP───> Flask API (/vulnerable)   [teaching target only]
```

Both apps expose: `register`, `login`, `orders` (list/create/detail/HTML view),
`profile`, `admin/audit`, `upload`, `download`, `fetch`, `deserialize`,
`debug/config`, `crash` and `health`. The threat model with trust boundaries and
a Mermaid data-flow diagram is in `docs/threat-model.md`.

## How to run

Requires Python 3.11+.

```bash
python3.11 -m venv .venv
source .venv/bin/activate
pip install -r secure/requirements.txt
```

Run the exploit tests (starts both apps in-process, no servers needed):

```bash
pytest -q
```

Run the vulnerable app on port 5000 (use a throwaway environment; its
requirements are deliberately old):

```bash
pip install -r vulnerable/requirements.txt
flask --app 'vulnerable.app:create_app()' run --port 5000
```

Run the secure app on port 5001:

```bash
JWT_SECRET='a-fake-secret-at-least-32-characters-long' \
  flask --app 'secure.app:create_app()' run --port 5001
```

The app refuses to start unless `JWT_SECRET` is at least 32 characters. The
value above is a fake local placeholder, not a real credential.

Build the hardened image in CI (or anywhere with a running Docker daemon):

```bash
docker build -f secure/Dockerfile -t secureship-secure .
docker run -p 5001:5001 -e JWT_SECRET='a-fake-secret-at-least-32-characters-long' secureship-secure
```

Terraform validation does not need AWS credentials:

```bash
terraform -chdir=terraform init -backend=false
terraform -chdir=terraform validate
```

## Tools

| Tool | Pinned version | Where it runs |
| --- | --- | --- |
| Semgrep | 1.188.0 | CI (`p/ci`), local evidence |
| Bandit | 1.9.4 | pre-commit, CI, local evidence |
| pip-audit | 2.10.1 | CI, local evidence |
| Gitleaks | 8.30.1 | pre-commit, CI, local evidence |
| Trivy | v0.77.0 | CI image and filesystem scans |
| Checkov | 3.4.14 | CI Terraform and Dockerfile scans |
| OWASP ZAP | action v0.15.0 | CI baseline against running `/secure` |
| Syft / SBOM action | v1.57.2 / v0.24.4 | CI SBOM artifact |
| cvss | 3.6 | CVSS base scores in the report |
| Terraform | 1.16.6 | local `fmt` and `validate` |
| actionlint | 1.7.12 | local workflow lint |

## Results

Local runs (raw JSON in `docs/scan-output/`, full detail in
`docs/vulnerability-report.md`):

| Check | `/vulnerable` | `/secure` |
| --- | --- | --- |
| pytest exploit tests (each checks both apps) | 12 passed | 12 passed |
| Semgrep `p/ci` ERROR findings | 1 | 0 |
| Bandit (`-ll`) Medium+ findings | 3 | 0 |
| pip-audit dependencies with known vulnerabilities | 6 | 0 |
| pip-audit unique advisory IDs | 40 | 0 |
| Gitleaks findings (fake values allowlisted) | 0 | 0 |

CI-only checks — Trivy image scan, Checkov, OWASP ZAP baseline, Syft SBOM and
all GitHub Actions jobs — are **pending CI run** in this workspace. The Docker
daemon is unavailable locally, so image builds are intentionally left to CI.
Paste the CI counts into `docs/vulnerability-report.md` after the first run.

## Lessons learned

_Fill this in after the walkthrough: what the exploit tests made concrete, which
scanner findings were noisy, and what you would add next._
