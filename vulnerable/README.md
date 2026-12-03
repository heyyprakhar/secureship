# Vulnerable app (teaching target)

**INTENTIONALLY VULNERABLE. Education only. Never deploy.**

This Flask API exists so the exploit tests in `/tests` and the "before" security
scans in CI have a realistic, deliberately broken target. It must never be
exposed to a network you care about.

## Run it

```bash
python3.11 -m venv .venv
source .venv/bin/activate
pip install -r vulnerable/requirements.txt   # deliberately old; use a throwaway venv
flask --app 'vulnerable.app:create_app()' run --port 5000
```

The requirements are pinned to old versions **on purpose** so that `pip-audit`
shows a meaningful "before" result. Do not install them into any environment
used for the secure app.

## What is broken

Twelve inline `VULN-xx` comments mark the flaws. See
`docs/vulnerability-report.md` for the full mapping once it is generated in
Stage 8.

| ID | Area |
| --- | --- |
| VULN-01 | SQL injection in order search |
| VULN-02 | Stored XSS in order note HTML |
| VULN-03 | IDOR on orders |
| VULN-04 | Broken auth: weak JWT secret, no expiry, caller-chosen role |
| VULN-05 | SSRF in URL fetch |
| VULN-06 | Insecure deserialization with pickle |
| VULN-07 | Path traversal in upload/download |
| VULN-08 | Hardcoded fake secrets |
| VULN-09 | No rate limiting on login |
| VULN-10 | Verbose error messages |
| VULN-11 | No security headers |
| VULN-12 | Outdated pinned dependencies |

All secrets in this folder are obviously fake strings such as `supersecret123`.
