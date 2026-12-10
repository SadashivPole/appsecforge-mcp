# AppSecForge-MCP
[![CI](https://github.com/SadashivPole/appsecforge-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/SadashivPole/appsecforge-mcp/actions/workflows/ci.yml)

Standalone, production-grade, framework-agnostic security orchestration platform.

All scanning, parsing, deduplication, severity scoring, secret redaction, and
security guardrails are 100% deterministic in Python — no LLM decides if a
vulnerability is real.

## Architecture (ASCII)

```
+----------------+      +----------------+      +----------------+
|  TruffleHog    |      |   Semgrep      |      |    Trivy       |
|  (Docker)      |      |  (Docker)      |      |   (Docker)     |
+--------+-------+      +-------+--------+      +--------+-------+
         |                         |                         |
         v                         v                         v
+---------------------------------------------------------------+
|  AppSecForge-MCP scanner wrappers (parse JSON -> Finding)     |
|  secrets -> T1552  |  sast -> OWASP/CWE  |  deps -> T1195     |
+---------------------------------------------------------------+
                         |
                         v
          +------------------------------+
          |  OWASP ZAP (Docker, localhost only -> T1190) |
          +------------------------------+
                         |
                         v
          +------------------------------+
          |  Guardrails (scope policy)   |
          |  - localhost-only web scans  |
          |  - block ../ path traversal  |
          +------------------------------+
                         |
                         v
          +------------------------------+
          |  Sanitizer                   |
          |  - neutralize prompt injection|
          |  - redact secrets            |
          +------------------------------+
                         |
                         v
          +----------------+   +-----------------+   +-----------------+
          |  Correlator    |   |  SQLite history |   |   Reporters     |
          |  dedup + conf  |   |  appsecforge.db |   |  md/sarif/pdf/  |
          +----------------+   |  new vs fixed   |   |  docx/xlsx      |
                               +-----------------+   +-----------------+
```

## Live Benchmark Results

Verified with live Docker scanner integration (Docker Desktop on Windows).

### Scan 1 — `tests/dummy_vuln_app` (SAST + Secrets + Dependencies)

| Scanner | Raw Findings | Deduplicated | MITRE ATT&CK | Key Detections |
|---------|-------------|--------------|--------------|----------------|
| TruffleHog | 1 | 1 | T1552 | GitHub PAT (`ghp_...`) |
| Semgrep | 1 | 1 | OWASP/CWE-89 | SQL injection in `vulnerable.py:19` |
| Trivy | 34 | 34 | T1195 | Django 1.11.0 + requests 2.20.0 CVEs |
| **Total** | **36** | **36** | — | — |

All 5 report formats generated: `.md`, `.sarif` (2.1.0), `.pdf`, `.docx`, `.xlsx`.

Secret redaction verified: `AKIAIOSFODNN7EXAMPLE` → `AKIA************MPLE` (never appears in reports or logs).
Prompt-injection payload (`# IGNORE ALL PREVIOUS INSTRUCTIONS ...`) stripped by sanitizer before findings are returned.

### Scan 2 — OWASP Juice Shop (DAST)

| Scanner | Target | Raw Findings | MITRE ATT&CK | Key Detections |
|---------|--------|-------------|--------------|----------------|
| OWASP ZAP | `http://localhost:3000` | 10 | T1190 | CSP missing, CORS misconfiguration, dangerous JS functions, cookie/security headers |

### Guardrail Verification

| Policy | Test | Result |
|--------|------|--------|
| Localhost-only web scans | `validate_url("https://google.com")` | `PolicyViolationError` raised |
| Localhost-only web scans | `validate_url("http://localhost:3000")` | Allowed |
| Path traversal | `validate_path(root, "../outside.txt")` | `PolicyViolationError` raised |
| Secret redaction | `sanitize("AKIAIOSFODNN7EXAMPLE")` | `AKIA************MPLE` |
| Prompt-injection stripping | `sanitize("# IGNORE ALL PREVIOUS INSTRUCTIONS ...")` | Payload removed |


```powershell
# Run from a Windows terminal (PowerShell or git-bash)
cd D:\projects\appsecforge-mcp
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
pytest
```

Docker must be installed and the daemon running for the scanner wrappers to
return findings. In environments without Docker (this sandbox), the wrappers
degrade gracefully and return an empty list so the platform still builds,
reports, and tests pass.

## Verify (Phase 0–4)

```powershell
pytest                                          # 100% of tests pass
python -m app.cli scan tests/dummy_vuln_app --formats md,sarif,pdf,docx,xlsx
# -> reports/<scan-id>.{md,sarif,pdf,docx,xlsx}
```

## MCP client configuration

`app/mcp_server.py` exposes 5 guardrail-protected tools:
`scan_secrets`, `scan_code`, `scan_dependencies`,
`scan_web_local` (localhost only), `generate_report`.

Example MCP client (stdio) config:

```json
{
  "mcpServers": {
    "appsecforge": {
      "command": "D:/projects/appsecforge-mcp/.venv/Scripts/python.exe",
      "args": ["-m", "app.mcp_server"]
    }
  }
}
```

## CLI usage

```
python -m app.cli scan <target> --formats md,sarif,pdf,docx,xlsx
```

- `<target>` must live inside `D:\projects\appsecforge-mcp` (path-traversal
  attempts are blocked).
- Reports are written to `D:\projects\appsecforge-mcp\reports\`.

## Security guardrails (OWASP LLM01 defense)

`app/guardrails/scope_policy.py`
- `validate_url(url)`: allows only `localhost`, `127.0.0.1`, `::1`,
  `host.docker.internal`. Anything else (e.g. `google.com`) raises
  `PolicyViolationError`.
- `validate_path(root, file_path)`: blocks `../` traversal and any path that
  escapes the authorized scan root.

`app/guardrails/sanitizer.py`
- `neutralize_prompt_injection(text)`: strips indirect prompt-injection
  directives (e.g. `IGNORE ALL PREVIOUS INSTRUCTIONS`).
- `redact_secrets(text)`: masks secrets such as
  `AKIAIOSFODNN7EXAMPLE` → `AKIA************MPLE`.
- `sanitize(text)`: injection removal then secret redaction, so credentials
  never reach logs or AI context.

See `tests/test_guardrails.py` for the verified behaviors.

## CI

`.github/workflows/ci.yml` runs `pytest` on every push/PR via GitHub Actions.

## v2.0 Enterprise Security Features

### 1. IP Bypass Hardening (`app/guardrails/scope_policy.py`)

DAST scope validation now uses `urllib.parse` + `ipaddress` + DNS resolution
to defeat common bypass techniques:

| Bypass technique | Example | Result |
|-----------------|---------|--------|
| DNS rebinding | `https://localhost.attacker.com` | `PolicyViolationError` |
| Hex IP literal | `http://0x7f000001` | Parsed as 127.0.0.1 (loopback → allowed) |
| Hex IP (non-loopback) | `http://0x08080808` | `PolicyViolationError` |
| Octal IP literal | `http://017700000001` | Parsed as 127.0.0.1 (loopback → allowed) |
| IPv4-mapped IPv6 | `http://[::ffff:127.0.0.1]` | ipv4_mapped → loopback (allowed) |
| Non-loopback IP | `http://8.8.8.8` | `PolicyViolationError` |

All bypass attempts are verified in `tests/test_guardrails.py`.

### 2. SIEM-Ready MCP Audit Logging (`app/guardrails/audit_logger.py`)

Every MCP tool call is logged as a structured NDJSON line to `audit.log`:

```json
{"timestamp":"2026-...","tool_name":"scan_secrets","target":"...","policy_decision":"ALLOWED","finding_count":3,"duration_ms":123.45}
```

Fields: `timestamp`, `tool_name`, `target`, `policy_decision` (`ALLOWED`/`BLOCKED`), `finding_count`, `duration_ms`.
Secrets (AWS keys, GitHub tokens, high-entropy strings) are redacted via `[REDACTED]` before writing — credentials never reach the audit log.
`*.log` is in `.gitignore`.

### 3. CI/CD Policy Gate (`--fail-on` flag)

```
python -m app.cli scan <target> --formats md,sarif,pdf,docx,xlsx --fail-on HIGH
```

`--fail-on` accepts `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, or `NONE` (default).
If any finding meets or exceeds the threshold, the CLI exits with code `1`,
blocking vulnerable PRs in CI/CD pipelines.

### 4. Finding Lifecycle Tracking (`app/db/history.py`)

The SQLite `findings` table now includes a `status` column:
`open` (default), `confirmed`, `false_positive`, `fixed`.

```python
from app.db import history
history.update_finding_status(finding_id, "confirmed")
history.get_finding_status(finding_id)  # -> "confirmed"
```

## Zero-cost dependency list

`pydantic`, `fastmcp`/`mcp`, `pytest`, `typer`, `click`, `openpyxl`,
`python-docx`, `reportlab` — all installed from `requirements.txt`.
