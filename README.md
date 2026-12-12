# AppSecForge-MCP

[![CI](https://github.com/SadashivPole/appsecforge-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/SadashivPole/appsecforge-mcp/actions/workflows/ci.yml)

Standalone, framework-agnostic security orchestration platform.

All scanning, parsing, deduplication, severity scoring, secret redaction, and
security guardrails are **100% deterministic in Python** — no LLM decides if a
vulnerability is real.

## What It Is

AppSecForge-MCP orchestrates four containerized scanners and exposes them
through three interfaces: a CLI, a FastAPI REST API, and a FastMCP server.

| Scanner | Tool | Maps To | MITRE ATT&CK |
|---------|------|---------|--------------|
| Secrets | TruffleHog | Hardcoded credentials | T1552 |
| SAST | Semgrep | Source code issues | OWASP Top 10 / CWE |
| Dependencies | Trivy | Vulnerable packages | T1195 |
| DAST | OWASP ZAP | Web application (localhost only) | T1190 |

## Requirements

- Python 3.11+
- Docker (Docker Desktop on Windows/macOS, or Docker Engine on Linux)
- Pinned Docker images: `trufflesecurity/trufflehog`, `returntocorp/semgrep`,
  `aquasec/trivy`, `zaproxy/zap-stable`

## Quick Start

```bash
# Clone
git clone https://github.com/SadashivPole/appsecforge-mcp.git
cd appsecforge-mcp

# Create venv and install
python -m venv .venv
source .venv/bin/activate   # Linux/macOS
# or: .venv\Scripts\activate  # Windows

pip install -e ".[dev]"

# Run tests
pytest

# Run a scan
python -m app.cli scan tests/dummy_vuln_app --formats md,sarif,pdf,docx,xlsx --fail-on HIGH

# Start MCP server (stdio)
python -m app.mcp_server

# Start REST API
APPSECFORGE_API_TOKEN=my-secret-token python -m app.api.main
```

## Exit Codes

| Code | Meaning |
|------|---------|
| 0 | Scan complete, gate passed |
| 1 | Gate failed (findings ≥ `--fail-on` threshold) |
| 2 | Policy/usage error (out-of-scope target) |
| 3 | One or more scanners failed (scan incomplete) |

## Configuration

All settings use the `APPSECFORGE_*` environment variable prefix. See
`docs/CONFIG.md` for the full reference.

Key settings:
- `APPSECFORGE_AUTHORIZED_ROOTS` — Authorized scan root directories
- `APPSECFORGE_DATA_DIR` — Data directory (default: `./.appsecforge/`)
- `APPSECFORGE_API_TOKEN` — Required API token for HTTP API
- `APPSECFORGE_ALLOW_NETWORK_VERIFICATION` — Allow outbound secret verification (default: false)

## Architecture

```
┌─────────────┐     ┌──────────────────┐     ┌─────────────────┐
│   CLI /     │────▶│   Scan Service   │────▶│ Scanner Wrappers  │
│   API / MCP │     │ (scan_service)   │     │ (Docker-based)    │
└─────────────┘     └──────────────────┘     └─────────────────┘
                                    │              │
                                    ▼              ▼
                          ┌─────────────────────────────────┐
                          │  Correlator + Guardrails        │
                          │  (dedup, scope, sanitize)      │
                          └─────────────────────────────────┘
                                    │
                                    ▼
                          ┌─────────────────────────────────┐
                          │  SQLite History + Reporters     │
                          │  (MD, SARIF, PDF, DOCX, XLSX)   │
                          └─────────────────────────────────┘
```

## CLI Commands

```
python -m app.cli scan <target> [--formats md,sarif,pdf,docx,xlsx] [--fail-on HIGH]
python -m app.cli dast <url>
python -m app.cli sbom <target> [--format cyclonedx|spdx]
python -m app.cli verify-scan <scan_id> --target <path>
python -m app.cli confirm <scan_id>
python -m app.cli diff <older> <newer>
python -m app.cli list
python -m app.cli show <scan_id>
python -m app.cli doctor
```

## REST API

Start with `APPSECFORGE_API_TOKEN=my-token python -m app.api.main`.
Endpoints include `POST /scan`, `GET /scans`, `GET /scans/{id}`,
`GET /scans/{id}/findings`, `GET /findings/{uid}`,
`POST /scans/{id}/confirm`, `POST /verify/{id}`.

See `docs/API.md` for full reference.

## MCP Server

Start with `python -m app.mcp_server` (stdio, default) or
`python -m app.mcp_server --transport http --token <token>`.

Tools: `scan_secrets`, `scan_code`, `scan_dependencies`,
`scan_web_local`, `scan_all`, `generate_report`, `list_scans`,
`get_scan`, `get_findings`, `diff_scans`, `verify_finding`.

See `docs/MCP.md` for client configuration examples.

## Security Guardrails (OWASP LLM01 Defense)

- **Scope policy:** DAST scans restricted to localhost/loopback only.
  `validate_url()` uses `urllib.parse` + `ipaddress` and fail-closes
  (no DNS resolution), preventing DNS rebinding attacks.
- **Path validation:** `resolve_scan_target()` blocks `../` traversal
  and escapes outside authorized roots.
- **Secret redaction:** All detected secrets are masked before reaching
  logs, API responses, MCP responses, or reports.
- **Prompt injection:** Indirect injection patterns are neutralized.
- **Output filtering:** Last-line redaction at every output sink.
- **Container hardening:** `--network none`, `--read-only`,
  `--cap-drop ALL`, `--security-opt no-new-privileges`, `--pids-limit`.

## Report Formats

Five formats are generated: Markdown, SARIF 2.1.0, PDF, DOCX, XLSX.
All use atomic write (temp file + rename), escape untrusted content,
and neutralize formula injection in Excel.

## SBOM

Generate CycloneDX or SPDX SBOMs via `trivy fs --format`:
```
python -m app.cli sbom <target> --format cyclonedx
```

No silent fallback: on failure, raises `SbomError`. A degraded mode
with `"degraded": true` is opt-in via `allow_degraded=True`.

## CI/CD

`.github/workflows/ci.yml` runs lint, type-check, unit tests (Python
3.11/3.12/3.13 on Linux + Windows), integration tests (Docker), and
security scans (`pip-audit`, `bandit`, dogfooding) on every push/PR.

## Documentation

- `docs/ARCHITECTURE.md` — System design and data flow
- `docs/API.md` — REST API reference
- `docs/MCP.md` — MCP server reference and client examples
- `docs/CONFIG.md` — Configuration reference
- `docs/DECISIONS.md` — Architecture decision records
- `docs/THREAT_MODEL.md` — Threat model and attacker analysis
- `docs/REMEDIATION_LOG.md` — v3.3.0 → v4.0.0 remediation log

## Limitations

- Regex-based prompt-injection filtering is best-effort; novel
  obfuscation techniques may not be detected.
- ZAP baseline is passive; active scanning requires explicit opt-in.
- Stdio MCP transport relies on OS process trust (no app-level token).
- Docker socket access (if mounted for containerized scanning) grants
  host-root-equivalent access.

## License

MIT. See `LICENSE`.
