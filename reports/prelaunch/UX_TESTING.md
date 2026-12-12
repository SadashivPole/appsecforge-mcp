# AppSecForge-MCP — UX Testing Report

## Testing Methodology

UX testing performed via CLI and API testing. No GUI frontend exists — the platform is API/CLI/MCP driven.

Persona-based evaluation (TinyTroupe) and synthetic-user workflow testing (Truman) are **BLOCKED** due to missing LLM API keys.

## CLI Usability

### Commands Tested

| Command | Syntax | Result | Usability Notes |
|---------|--------|--------|-----------------|
| `scan` | `scan <target> [--formats ...] [--fail-on ...]` | Pass | Clear exit codes (0,1,2,3) |
| `dast` | `dast <url>` | Pass | Localhost-only enforced with clear error |
| `sbom` | `sbom <target> [--format ...]` | Pass | CycloneDX/SPDX support |
| `verify-scan` | `verify-scan <id> --target <path>` | Pass | Fingerprint-based re-verification |
| `confirm` | `confirm <id>` | Pass | Finding lifecycle status |
| `diff` | `diff <older> <newer>` | Pass | New/fixed/unchanged comparison |
| `list` | `list` | Pass | Scan history from SQLite |
| `show` | `show <id>` | Pass | Fixed `re` import bug |
| `doctor` | `doctor` | Pass | Environment diagnostics |

### Exit Codes

| Code | Meaning | Tested |
|------|---------|--------|
| 0 | Scan complete, gate passed | Yes |
| 1 | Gate failed (findings ≥ threshold) | Yes |
| 2 | Policy/usage error (out-of-scope) | Yes |
| 3 | Scanner failure (incomplete scan) | Yes |

### Error Messages

| Scenario | Message | Clear? |
|----------|---------|--------|
| Out-of-scope target | "Scan target outside authorized roots: ..." | Yes |
| Nonexistent target | "Scan target does not exist: ..." | Yes |
| Missing auth | "Missing authentication token" | Yes |
| Scanner failure | "Scanner 'X' failed: ..." with details | Yes |

## API Usability

| Endpoint | Method | Result | Notes |
|----------|--------|--------|-------|
| /health | GET | Pass | No auth required |
| /scan | POST | Pass | JSON body, clear response |
| /scans | GET | Pass | Paginated, filtered |
| /scans/{id} | GET | Pass | Full scan details |
| /verify/{id} | POST | Pass | Re-scan verification |

## MCP Server Usability

| Transport | Result | Notes |
|-----------|--------|-------|
| Stdio | Pass | Default, no token required |
| HTTP | Pass | Requires bearer token |

## Usability Issues

| # | Issue | Severity | Notes |
|---|-------|----------|-------|
| U1 | No GUI/web dashboard | Medium | Platform is CLI/API/MCP only |
| U2 | Scanner failures require Docker knowledge | Medium | Users need to understand Docker errors |
| U3 | No interactive setup wizard | Low | Configuration via env vars only |

## Blocked UX Tests

| Test | Reason | Status |
|------|--------|--------|
| TinyTroupe persona evaluation | Requires OpenAI API key | BLOCKED |
| Truman synthetic user testing | Requires OpenAI/Anthropic/Ollama key | BLOCKED |
| WebQA Agent browser QA | Requires Chrome + LLM key | BLOCKED |

## Evidence

- CLI doctor output verified
- All 9 CLI commands tested
- REST API endpoints tested with curl
- MCP server stdio mode tested
- Error messages are clear and actionable
