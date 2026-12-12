# Configuration Reference

AppSecForge-MCP is configured via environment variables with the
`APPSECFORGE_*` prefix. Use `pydantic-settings` for validation.

## Paths

| Variable | Default | Description |
|----------|---------|-------------|
| `APPSECFORGE_AUTHORIZED_ROOTS` | Current working directory | Authorized scan root directories (comma-separated) |
| `APPSECFORGE_DATA_DIR` | `./.appsecforge/` | Data directory (DB, audit log, reports) |

## Scanner Timeouts (seconds)

| Variable | Default | Description |
|----------|---------|-------------|
| `APPSECFORGE_SCANNER_TIMEOUT_SECRETS` | 300 | TruffleHog scan timeout |
| `APPSECFORGE_SCANNER_TIMEOUT_SAST` | 300 | Semgrep scan timeout |
| `APPSECFORGE_SCANNER_TIMEOUT_DEPS` | 600 | Trivy scan timeout |
| `APPSECFORGE_SCANNER_TIMEOUT_DAST` | 300 | ZAP scan timeout |
| `APPSECFORGE_SCANNER_TIMEOUT_SBOM` | 600 | Trivy SBOM timeout |

## Docker Hardening

| Variable | Default | Description |
|----------|---------|-------------|
| `APPSECFORGE_DOCKER_NETWORK_NONE` | `true` | Run TruffleHog/Semgrep/Trivy with --network none |
| `APPSECFORGE_DOCKER_READ_ONLY` | `true` | Run containers with --read-only |
| `APPSECFORGE_DOCKER_CAP_DROP_ALL` | `true` | Run containers with --cap-drop ALL |
| `APPSECFORGE_DOCKER_NO_NEW_PRIVS` | `true` | Run containers with --security-opt no-new-privileges |
| `APPSECFORGE_DOCKER_PIDS_LIMIT` | 50 | Container PID limit |
| `APPSECFORGE_DOCKER_MEMORY_LIMIT` | (none) | Container memory limit (e.g. "512m") |
| `APPSECFORGE_DOCKER_CPU_LIMIT` | (none) | Container CPU limit (e.g. "1.5") |

## Semgrep

| Variable | Default | Description |
|----------|---------|-------------|
| `APPSECFORGE_SEMGREP_CONFIG` | `p/owasp-top-ten` | Semgrep ruleset (auto = network, local path = offline) |

## Trivy

| Variable | Default | Description |
|----------|---------|-------------|
| `APPSECFORGE_TRIVY_SCANNERS` | `vuln` | Trivy scanner types (vuln, secret, config, misconfig) |
| `APPSECFORGE_TRIVY_SKIP_DB_UPDATE` | `true` | Skip Trivy DB update (use cached DB) |

## API / MCP

| Variable | Default | Description |
|----------|---------|-------------|
| `APPSECFORGE_API_HOST` | `127.0.0.1` | API bind host |
| `APPSECFORGE_API_PORT` | 8000 | API bind port |
| `APPSECFORGE_API_TOKEN` | (none) | Required API token (unset = auth disabled) |
| `APPSECFORGE_MCP_TOKEN` | (none) | Required MCP HTTP transport token |
| `APPSECFORGE_MCP_TRANSPORT` | `stdio` | stdio or http |
| `APPSECFORGE_MCP_INSECURE_NO_AUTH` | `false` | Allow MCP HTTP without auth (loopback only) |

## Network Verification

| Variable | Default | Description |
|----------|---------|-------------|
| `APPSECFORGE_ALLOW_NETWORK_VERIFICATION` | `false` | Allow outbound network verification of secrets |

## Concurrency

| Variable | Default | Description |
|----------|---------|-------------|
| `APPSECFORGE_MAX_CONCURRENT_SCANS` | 3 | Maximum concurrent scans |

## Lazy Configuration

Settings are created lazily via `get_settings()`, cached, and overridable in
tests via `reset_settings()`.

## Data Directory

`DATA_DIR` is created on demand with `parents=True`. Holds:
- `appsecforge.db` — SQLite scan history
- `audit.log` — NDJSON audit log
- `reports/` — Generated scan reports
- `.secret_key` — HMAC key for secret fingerprinting
