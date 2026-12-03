<!-- OPTIONAL ANIMATION: delete the two animated <img> blocks below and the footer <img> for a plain header -->
<div align="center">

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:0f2027,50:203a43,100:2c5364&height=200&section=header&text=SecureShip&fontSize=60&fontColor=ffffff&animation=fadeIn&fontAlignY=38&desc=Application%20Security%20Portfolio%20Project&descAlignY=58&descSize=20" alt="SecureShip banner" width="100%"/>

<img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=600&size=20&duration=3000&pause=1000&color=2F81F7&center=true&vCenter=true&width=720&lines=Intentionally+vulnerable+Flask+API;Hardened+secure+version+of+the+same+API;Exploit+tests+prove+every+fix;DevSecOps+pipeline%3A+9+of+9+CI+jobs+passed" alt="Typing animation"/>

</div>

---

## Table of Contents

1. [Introduction](#introduction)
2. [Disclaimer](#disclaimer)
3. [Repository Structure](#repository-structure)
4. [Architecture](#architecture)
5. [Security Controls](#security-controls)
6. [Getting Started](#getting-started)
7. [Security Tooling](#security-tooling)
8. [Results](#results)
9. [Skills Demonstrated](#skills-demonstrated)
10. [Lessons Learned](#lessons-learned)

---

## Introduction

**SecureShip** is an Application Security (AppSec) portfolio project. It
contains two versions of the same Flask REST API:

- **`/vulnerable`**: an intentionally insecure version containing 12 labeled
  flaws, referenced in the code as `VULN-01` through `VULN-12`.
- **`/secure`**: a hardened version with the same endpoints, where each flaw is
  fixed and marked with the matching comment `FIX-01` through `FIX-12`.

Every fix is verified by an automated exploit test, and a GitHub Actions
pipeline runs security scanners against the code, dependencies, container image
and infrastructure definitions.

**Project objectives**

1. Demonstrate how common web vulnerabilities are exploited.
2. Show the corresponding secure coding fix for each one.
3. Prove each fix with a repeatable automated test.
4. Detect security regressions automatically with a CI pipeline.

---

## Disclaimer

> **The `/vulnerable` application is INTENTIONALLY VULNERABLE.**
> It is for education and demonstration only. **Never deploy it** to a
> production or publicly reachable environment.
>
> All credentials in this repository are obviously fake placeholder strings,
> such as `supersecret123`. No real secrets are stored here.

---

## Repository Structure

| Path | Purpose |
| --- | --- |
| `vulnerable/` | Flask REST API with 12 labeled flaws (`VULN-01` to `VULN-12`) |
| `secure/` | Hardened API with matching fixes (`FIX-01` to `FIX-12`) and its Dockerfile |
| `tests/` | 12 pytest cases. Each exploits `/vulnerable` and fails if `/secure` is exploitable |
| `terraform/` | Small hardened AWS setup for private, encrypted uploads |
| `.checkov.yaml` | Documented Checkov exceptions for optional S3 hardening checks |
| `.github/workflows/security.yml` | Security pipeline with pinned scanner versions and artifact uploads |
| `docs/` | Threat model, vulnerability report, and raw local scan evidence |
| `docs/threat-model.md` | STRIDE analysis, trust boundaries and a Mermaid data-flow diagram |
| `docs/vulnerability-report.md` | Findings with CVSS scores, exploit steps and fixes |
| `docs/scan-output/` | Raw JSON output from local scanner runs |

---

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

**Shared endpoints.** Both applications expose the same set of endpoints:

| Area | Endpoints |
| --- | --- |
| Accounts | `register`, `login`, `profile` |
| Orders | `orders` (list, create, detail, HTML view) |
| Administration | `admin/audit` |
| Files | `upload`, `download` |
| Network and data | `fetch`, `deserialize` |
| Diagnostics | `debug/config`, `crash`, `health` |

The full threat model, including trust boundaries and a Mermaid data-flow
diagram, is documented in [`docs/threat-model.md`](docs/threat-model.md).

---

## Security Controls

The `/secure` application applies these controls, as shown in the architecture
above:

| Control | Where it applies |
| --- | --- |
| JWT authentication | API access |
| Role-based access control (RBAC) | Protected and admin endpoints |
| Rate limiting | API requests |
| Parameterized SQL queries | Database access |
| bcrypt password hashing | Stored credentials |
| `secure_filename` handling | File uploads |
| Host allowlist and private-IP blocking | Outbound URL fetching |
| Structured JSON logging | Log output |
| Private, encrypted storage (Terraform) | Uploaded files in S3 |

The app also refuses to start unless `JWT_SECRET` is at least 32 characters
long.

---

## Getting Started

**Prerequisite:** Python 3.11 or newer.

### Step 1. Set up the environment

```bash
python3.11 -m venv .venv
source .venv/bin/activate
pip install -r secure/requirements.txt
```

### Step 2. Run the exploit tests

The tests start both apps in-process, so no servers are required.

```bash
pytest -q
```

### Step 3. Run the vulnerable app (port 5000)

Use a throwaway environment, because its requirements are deliberately old.

```bash
pip install -r vulnerable/requirements.txt
flask --app 'vulnerable.app:create_app()' run --port 5000
```

### Step 4. Run the secure app (port 5001)

```bash
JWT_SECRET='a-fake-secret-at-least-32-characters-long' \
  flask --app 'secure.app:create_app()' run --port 5001
```

The value above is a fake local placeholder, not a real credential.

### Step 5. Build the hardened Docker image

Run this in CI or on any machine with a running Docker daemon.

```bash
docker build -f secure/Dockerfile -t secureship-secure .
docker run -p 5001:5001 -e JWT_SECRET='a-fake-secret-at-least-32-characters-long' secureship-secure
```

### Step 6. Validate the Terraform configuration

No AWS credentials are required.

```bash
terraform -chdir=terraform init -backend=false
terraform -chdir=terraform validate
```

---

## Security Tooling

| Category | Tool | Pinned version | Where it runs |
| --- | --- | --- | --- |
| SAST | Semgrep | 1.188.0 | CI (`p/ci`), local evidence |
| SAST | Bandit | 1.9.4 | pre-commit, CI, local evidence |
| Dependency scanning | pip-audit | 2.10.1 | CI, local evidence |
| Secret scanning | Gitleaks | 8.30.1 | pre-commit, CI, local evidence |
| Container scanning | Trivy | v0.77.0 | CI image and filesystem scans |
| IaC scanning | Checkov | 3.4.14 | CI Terraform and Dockerfile scans |
| DAST | OWASP ZAP | action v0.15.0 | CI baseline against running `/secure` |
| SBOM | Syft / SBOM action | v1.57.2 / v0.24.4 | CI SBOM artifact |
| Scoring | cvss | 3.6 | CVSS base scores in the report |
| IaC validation | Terraform | 1.16.6 | Local `fmt` and `validate` |
| Workflow linting | actionlint | 1.7.12 | Local workflow lint |

---

## Results

### Local scan results

Raw JSON output is stored in `docs/scan-output/`. Full detail is in
[`docs/vulnerability-report.md`](docs/vulnerability-report.md).

| Check | `/vulnerable` | `/secure` |
| --- | :---: | :---: |
| pytest exploit tests (each checks both apps) | 12 passed | 12 passed |
| Semgrep `p/ci` ERROR findings | 1 | 0 |
| Bandit (`-ll`) Medium+ findings | 3 | 0 |
| pip-audit dependencies with known vulnerabilities | 6 | 0 |
| pip-audit unique advisory IDs | 40 | 0 |
| Gitleaks findings (fake values allowlisted) | 0 | 0 |

### CI scan results

CI run [47099676853](https://github.com/heyyprakhar/secureship/actions/runs/47099676853)
on commit `1736ad3` passed all 9 jobs.

| Check | Result |
| --- | :---: |
| Trivy image, `/secure` (HIGH/CRITICAL) | 0 |
| Trivy filesystem, `/vulnerable` (HIGH/CRITICAL) | 9 (1 critical, 8 high) |
| Checkov Terraform | 12 passed, 0 failed |
| Checkov secure Dockerfile | 65 passed, 0 failed |
| OWASP ZAP baseline, `/secure` | 0 high, 1 medium, 2 low, 1 informational |
| Syft SPDX SBOM, `/secure` | 8 package entries |

### Issues caught by CI

The Docker daemon is unavailable in the local workspace, so the image build,
Trivy image scan and Checkov Dockerfile scan were validated by CI. The first CI
runs also caught two issues that local scans could not:

1. **Five optional S3 hardening checks** in Checkov, now documented as
   exceptions in `.checkov.yaml`.
2. **A setuptools CVE vendored inside pip**, fixed by removing pip from the
   runtime image.

### Remaining findings

The OWASP ZAP baseline on `/secure` still reports a missing
`form-action`/`base-uri` CSP directive, a missing Permissions-Policy header and
a version-revealing `Server` header.

---

## Skills Demonstrated

| Area | Evidence in this repository |
| --- | --- |
| Secure coding | Vulnerable and fixed versions of the same API |
| Exploit verification | 12 pytest exploit tests |
| Threat modeling | STRIDE analysis and data-flow diagram |
| Static analysis (SAST) | Semgrep and Bandit |
| Dependency and supply-chain security | pip-audit and Syft SBOM |
| Secret detection | Gitleaks and pre-commit |
| Container and IaC security | Trivy, Checkov, hardened Dockerfile and Terraform |
| Dynamic testing (DAST) | OWASP ZAP baseline scan |
| Vulnerability management | CVSS scoring and a findings report |
| DevSecOps | GitHub Actions pipeline with a security gate |

---

## Lessons Learned

1. **Exploits make flaws concrete.** A forged JWT with `role=admin` reached
   `/admin/audit`, and a pickled `eval` payload wrote a marker file. Seeing the
   marker appear is more convincing than a scanner severity label.
2. **Scanner scope matters.** Semgrep's `p/ci` caught one injection pattern,
   while pip-audit and Trivy surfaced dependency age and image contents that no
   source-only scan would see. The Trivy finding was not in the application code
   at all: pip 26.3 vendors setuptools 70.3.0, so removing pip from the runtime
   image fixed it.
3. **Infrastructure scanners are not one-size-fits-all.** Checkov's S3 checks
   assume replication, access logging, KMS and lifecycle policies. The demo
   bucket is private, versioned and SSE-S3 encrypted, so those checks are
   documented exceptions rather than silent suppressions.
4. **Some hardening belongs outside the app.** The remaining ZAP findings are
   missing CSP directives, a missing Permissions-Policy header and a
   version-revealing `Server` header. Removing the server banner is typically
   handled by a reverse proxy rather than by the Flask application.

---

<div align="center">

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:0f2027,50:203a43,100:2c5364&height=100&section=footer" alt="footer" width="100%"/>

</div>
