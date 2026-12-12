# Architecture

AppSecForge-MCP is a standalone, framework-agnostic security orchestration
platform that unifies containerized scanners into a single deterministic
pipeline.

## Data Flow

```
┌─────────────┐     ┌──────────────────┐     ┌─────────────────┐
│   User /    │────▶│   Scan Service   │────▶│  Scanner Wrappers │
│   CLI /     │     │  (scan_service)  │     │  (Docker-based)   │
│   MCP / API │     └──────────────────┘     └─────────────────┘
└─────────────┘                     │              │
                                    │              ▼
                                    │     ┌─────────────────┐
                                    │     │ TruffleHog      │
                                    │     │ Semgrep         │
                                    │     │ Trivy           │
                                    │     │ OWASP ZAP       │
                                    │     └─────────────────┘
                                    │              │
                                    ▼              ▼
                           ┌─────────────────────────────────┐
                           │   Correlator (deduplication)   │
                           │   Guardrails (scope + sanitize) │
                           └─────────────────────────────────┘
                                    │
                                    ▼
                           ┌─────────────────────────────────┐
                           │   SQLite History (appsecforge.db)│
                           └─────────────────────────────────┘
                                    │
                                    ▼
                           ┌─────────────────────────────────┐
                           │   Reporters (MD, SARIF, PDF,    │
                           │   DOCX, XLSX, SBOM)            │
                           └─────────────────────────────────┘
```

## Components

### Scan Service (`app/services/scan_service.py`)

Orchestrates scanner execution. Runs scanners concurrently via
`ThreadPoolExecutor`, records per-scanner status (`ok`, `failed`,
`blocked`, `skipped`), never swallows exceptions, and returns a
`ScanResult` with `partial` flag.

### Scanner Wrappers (`app/scanners/`)

Each scanner wraps a Docker container:
- `secrets_scanner.py` — TruffleHog (MITRE T1552)
- `sast_scanner.py` — Semgrep (OWASP Top 10 / CWE)
- `deps_scanner.py` — Trivy (MITRE T1195)
- `dast_scanner.py` — OWASP ZAP (MITRE T1190, localhost only)

All use `build_docker_cmd()` from `base.py` with container hardening:
`--network none`, `--read-only`, `--cap-drop ALL`,
`--security-opt no-new-privileges`, `--pids-limit`.

### Guardrails (`app/guardrails/`)

- `scope_policy.py` — `resolve_scan_target()`, `validate_url()` (fail closed,
  no DNS resolution), `rewrite_for_docker()`
- `sanitizer.py` — Prompt-injection neutralization, secret redaction
- `output_filter.py` — Last-line redaction for all output paths
- `audit_logger.py` — Thread-safe NDJSON audit log with rotation

### Database (`app/db/history.py`)

SQLite with WAL mode, context-managed connections, `schema_version` table,
full-fidelity finding storage, fingerprint-based deduplication,
pagination, finding lifecycle tracking.

### Correlator (`app/engine/correlator.py`)

Deterministic deduplication by fingerprint. Same CVE + different packages
remain separate. Same line + different CWE remains separate. No automatic
severity bump (default off).

### Reporters (`app/reporters/`)

Markdown, SARIF 2.1.0, PDF, DOCX, XLSX, SBOM (CycloneDX/SPDX). All use
atomic write (temp file + rename), escape untrusted content, neutralize
formula injection.

### CLI (`app/cli.py`)

Commands: `scan`, `dast`, `sbom`, `verify-scan`, `confirm`, `diff`, `list`,
`show`, `doctor`.

### REST API (`app/api/main.py`)

FastAPI v4 with Bearer token authentication, `/scan`, `/scans`,
`/scans/{id}`, `/scans/{id}/findings`, `/findings/{uid}`,
`/scans/{id}/confirm`, `/verify/{id}`, `/scans/{id}/reports/{fmt}`.

### MCP Server (`app/mcp_server.py`)

FastMCP server with stdio (default) and HTTP transport. Tools:
`scan_secrets`, `scan_code`, `scan_dependencies`, `scan_web_local`,
`scan_all`, `generate_report`, `list_scans`, `get_scan`, `get_findings`,
`diff_scans`, `verify_finding`.

## Trust Boundaries

| Boundary | Control |
|----------|---------|
| Scanner container | `--network none`, `--read-only`, `--cap-drop ALL` |
| Scan target path | `resolve_scan_target()` — must be inside `ALLOWED_ROOTS` |
| DAST URL | `validate_url()` — localhost only, fail closed, no DNS |
| Untrusted content | `output_filter.py` — redaction at every output sink |
| Secrets | Never stored in plaintext; HMAC fingerprint only |
| Audit log | Thread-safe NDJSON, rotation, secrets redacted |

## Determinism Guarantee

All vulnerability decisions are made by deterministic Python code. No LLM
is involved in scanning, confirmation, verification, or reporting.
