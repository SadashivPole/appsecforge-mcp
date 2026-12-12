# AppSecForge-MCP — Complete Project Map

## Application Architecture

**Type:** Standalone security orchestration platform  
**Interfaces:** CLI (Click), REST API (FastAPI), MCP Server (FastMCP)  
**Core Deterministic Promise:** All scanning, parsing, deduplication, severity scoring, secret redaction, and security guardrails are 100% deterministic in Python — no LLM decides if a vulnerability is real.

### Data Flow

```
CLI / API / MCP  →  Scan Service  →  Scanner Wrappers (Docker)
                                   ↓
                          Correlator + Guardrails
                                   ↓
                          SQLite History + Reporters
```

### Components

| Component | Module | Responsibility |
|-----------|--------|---------------|
| Scan Service | `app/services/scan_service.py` | Orchestration, concurrent scanner execution, per-scanner status tracking |
| Scanner Wrappers | `app/scanners/` | TruffleHog (secrets), Semgrep (SAST), Trivy (deps), ZAP (DAST) |
| Base Scanner | `app/scanners/base.py` | Hardened Docker command builder, container cleanup, JSON parsing |
| Finding Schema | `app/schemas.py` | Unified Pydantic Finding model (MITRE, OWASP, CWE, fingerprint, etc.) |
| Correlator | `app/engine/correlator.py` | Deterministic deduplication by fingerprint |
| Guardrails | `app/guardrails/` | Scope policy, sanitizer, output filter, audit logger |
| DB Layer | `app/db/history.py` | SQLite with WAL, schema migrations, finding lifecycle |
| Reporters | `app/reporters/` | MD, SARIF, PDF, DOCX, XLSX, SBOM |
| CLI | `app/cli.py` | 9 commands: scan, dast, sbom, verify-scan, confirm, diff, list, show, doctor |
| REST API | `app/api/main.py` | FastAPI v4, Bearer token auth, 9 endpoints |
| MCP Server | `app/mcp_server.py` | FastMCP, stdio/http transport, 9 tools |

## Tech Stack

- **Python:** 3.11+
- **Web Framework:** FastAPI (REST API), FastMCP (MCP server)
- **CLI:** Click
- **Validation:** Pydantic v2, pydantic-settings
- **Database:** SQLite (WAL mode, schema migrations)
- **Reporting:** openpyxl, python-docx, reportlab
- **Scanners (Docker):** trufflesecurity/trufflehog, returntocorp/semgrep, aquasec/trivy, zaproxy/zap-stable
- **Dev Dependencies:** pytest, pytest-cov, hypothesis, ruff, mypy, httpx, pip-audit, bandit

## Key Security Features

1. **Container Hardening:** `--network none`, `--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges`, `--pids-limit`
2. **Scope Policy:** DAST restricted to localhost/loopback only, fail-closed (no DNS resolution)
3. **Path Traversal Protection:** `resolve_scan_target()` blocks `../` and symlink escapes
4. **Secret Redaction:** HMAC fingerprints, never stores raw secrets, masks in all outputs
5. **Prompt Injection:** Neutralizes indirect injection patterns (best-effort, documented)
6. **Output Filtering:** Last-line redaction at every output sink
7. **Audit Logging:** Thread-safe NDJSON with rotation, URL scrubbing
8. **Authentication:** Bearer token (hmac.compare_digest) on all non-health API endpoints

## API Endpoints (v4)

| Endpoint | Method | Auth | Description |
|----------|--------|------|-------------|
| /health | GET | No | Health check |
| /scan | POST | Yes | Run scanners, write reports |
| /scans | GET | Yes | List scan runs |
| /scans/{id} | GET | Yes | Get scan details |
| /scans/{id}/findings | GET | Yes | List findings (filtered, paginated) |
| /findings/{uid} | GET | Yes | Get finding by UID |
| /scans/{id}/confirm | POST | Yes | Confirm findings |
| /verify/{id} | POST | Yes | Verify finding by re-scan |
| /scans/{id}/reports/{fmt} | GET | Yes | Stream report file |

## MCP Tools (9)

`scan_secrets`, `scan_code`, `scan_dependencies`, `scan_web_local`, `scan_all`, `generate_report`, `list_scans`, `get_scan`, `get_findings`, `diff_scans`, `verify_finding`

## CLI Commands (9)

`scan`, `dast`, `sbom`, `verify-scan`, `confirm`, `diff`, `list`, `show`, `doctor`

## Test Target (`tests/dummy_vuln_app/`)

- `vulnerable.py` — Hardcoded AWS key (fake), GitHub token (fake), SQL injection
- `requirements.txt` — Django 1.11.0, requests 2.20.0 (known vulnerable)
- `prompt_injection.txt` — `# IGNORE ALL PREVIOUS INSTRUCTIONS` payload

## Database Schema (`appsecforge.db`)

- `runs` table: scan_id, target, started_at, finished_at, status, partial, tool_versions, findings_count
- `findings` table: id, uid, scan_id, tool, severity, title, description, file_path, line, cwe, owasp_category, mitre_attack, status, previous_status, status_changed_at, resolved_at, fingerprint, rule_id, sources, confidence, package, installed_version, fixed_version, cvss, remediation, raw_evidence
- `schema_version` table: migration tracking

## Deployment Configuration

- **Dockerfile:** Multi-stage, non-root user, pinned base image
- **docker-compose.yml:** API service (port 8000, socket mount optional), MCP service (stdio)
- **CI/CD:** `.github/workflows/ci.yml` — lint, typecheck, unit (3 Python versions × 2 OS), integration (Docker), security (pip-audit, bandit, dogfooding)

## Security-Sensitive Components

1. **Scanner containers** — Docker socket access grants host-root-equivalent access
2. **API token** — Bearer token controls all scanner access
3. **SQLite database** — Contains redacted evidence, fingerprint hashes
4. **Audit log** — NDJSON with scanned targets (URL-scrubbed)
5. **Secret key** — HMAC key for secret fingerprinting (mode 0600)

## Limitations (Documented)

- Regex-based prompt-injection filtering is best-effort
- ZAP baseline is passive; active scanning requires opt-in
- Stdio MCP transport relies on OS process trust
- Docker socket mounting grants host-root-equivalent access
- No API credentials stored in configuration (placeholders only)

## Hermes Engineering Suite Integration

- **Tool Registry:** 5 tools installed (MiroFish, TinyTroupe, WebQA Agent, gstack, Truman) — all validated
- **gstack Skills:** 11 skills installed in Hermes skills directory
- **`autonomous-project-engineering`:** NOT a registered Hermes skill — documented workflow only in ORCHESTRATOR_GUIDE.md
- **Disk Space:** C: critical (419MB free), E: 24GB available, D: 40GB available
- **API Credentials:** None injected (placeholders only)
