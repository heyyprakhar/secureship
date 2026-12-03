# Local scan evidence

These JSON files are the raw output of the commands below, run on
2026-12-03 with Python 3.14.8 in a local virtualenv. They are kept so every
number in `docs/vulnerability-report.md` is traceable to a real tool run.

```bash
SEMGREP_SEND_METRICS=off semgrep scan --config p/ci --json \
  --output docs/scan-output/semgrep-vulnerable.json vulnerable
SEMGREP_SEND_METRICS=off semgrep scan --config p/ci --severity ERROR --error --json \
  --output docs/scan-output/semgrep-secure.json secure

bandit -r vulnerable -ll -f json -o docs/scan-output/bandit-vulnerable.json
bandit -r secure -ll -f json -o docs/scan-output/bandit-secure.json

pip-audit -r vulnerable/requirements.txt -f json -o docs/scan-output/pip-audit-vulnerable.json --progress-spinner off
pip-audit -r secure/requirements.txt -f json -o docs/scan-output/pip-audit-secure.json --progress-spinner off

gitleaks detect --config .gitleaks.toml --source vulnerable --no-git \
  --report-format json --report-path docs/scan-output/gitleaks-vulnerable.json
gitleaks detect --config .gitleaks.toml --source secure --no-git \
  --report-format json --report-path docs/scan-output/gitleaks-secure.json
```

Tool versions used: Semgrep 1.188.0, Bandit 1.9.4, pip-audit 2.10.1,
Gitleaks 8.30.1, cvss 3.6.

Counts read directly from those files:

| Tool | Metric | `/vulnerable` | `/secure` |
| --- | --- | --- | --- |
| Semgrep `p/ci` | ERROR-severity findings | 1 | 0 |
| Bandit `-ll` | Medium+ findings | 3 | 0 |
| pip-audit | dependencies with known vulnerabilities | 6 | 0 |
| pip-audit | unique advisory IDs | 40 | 0 |
| Gitleaks | findings (fake values allowlisted) | 0 | 0 |
| pytest | exploit tests passed (each test checks both apps) | 12 total | 12 total |
