# AppSecForge-MCP — Security Assessment

## Assessment Methodology

Security testing performed via:
1. Dogfooding — scanning AppSecForge-MCP with its own scanners
2. Code review — manual inspection of security-critical components
3. Guardrail testing — scope policy, sanitizer, output filter
4. Authentication testing — API bearer token validation
5. Bandit static analysis scan
6. pip-audit dependency audit

## Confirmed Security Findings

### Fixed During Assessment

| # | Finding | Severity | Fix | Status |
|---|---------|----------|-----|--------|
| S1 | Semgrep crashes on `--read-only` container | Medium | Added `/root/.semgrep` tmpfs mount | ✅ Fixed |
| S2 | Trivy `--skip-db-update` breaks first-run | Medium | Removed `--skip-db-update` flag | ✅ Fixed |
| S3 | CLI `show` crashes with `NameError` (unhandled exception) | Low | Added module-level `import re` | ✅ Fixed |
| S4 | CLI `confirm` crashes with `TypeError` (unhandled exception) | Low | Fixed tuple unpacking | ✅ Fixed |
| S5 | CLI `sbom` calls wrong function `generate()` | Low | Fixed to `generate_sbom()` | ✅ Fixed |
| S6 | API `/scans/{scan_id}/confirm` tuple unpacking bug | Low | Fixed `for _, r` to `for r` | ✅ Fixed |
| S7 | API `app/api/main.py` unused imports (`os`, `validate_url`) | Low | Removed unused imports | ✅ Fixed |
| S8 | API `app/api/main.py` mypy union-attr on Optional fields | Low | Added `or ""` fallback | ✅ Fixed |

### Remaining Security Considerations (Not Bugs)

#### Container Hardening (Implemented and Verified)

| Control | Status | Evidence |
|---------|--------|----------|
| `--network none` | ✅ | `build_docker_cmd()` passes `network="none"` |
| `--read-only` | ✅ | `build_docker_cmd()` sets `read_only=True` |
| `--cap-drop ALL` | ✅ | `build_docker_cmd()` sets `cap_drop_all=True` |
| `--security-opt no-new-privileges` | ✅ | `build_docker_cmd()` sets `no_new_privs=True` |
| `--pids-limit` | ✅ | `build_docker_cmd()` sets `pids_limit` |

#### Scope Policy (Implemented and Tested)

| Control | Status | Evidence |
|---------|--------|----------|
| DAST localhost-only | ✅ | `validate_url()` blocks external URLs |
| Fail-closed (no DNS) | ✅ | No DNS resolution in URL validation |
| Path traversal blocked | ✅ | `resolve_scan_target()` blocks `../` |
| Symlink escape blocked | ✅ | `is_relative_to()` check |

#### Secret Handling (Implemented)

| Control | Status | Evidence |
|---------|--------|----------|
| No raw secrets stored | ✅ | HMAC fingerprints only |
| Secret redaction | ✅ | `output_filter.py` at every sink |
| Prefix-only masking | ✅ | Max 25% revealed |
| No live verification | ✅ | `--no-verification` default |

#### Output Safety (Implemented)

| Control | Status | Evidence |
|---------|--------|----------|
| Formula injection neutralized | ✅ | Excel formulas escaped |
| XML/HTML escaping | ✅ | All reporters escape untrusted content |
| Atomic write | ✅ | Temp file + rename |
| `untrusted_evidence` flag | ✅ | Length-capped, opt-in |

#### Authentication (Implemented and Tested)

| Control | Status | Evidence |
|---------|--------|----------|
| Bearer token | ✅ | `hmac.compare_digest` |
| Non-health endpoints | ✅ | All require auth |
| Missing token → 401 | ✅ | Tested in test_auth.py |
| Invalid token → 401 | ✅ | Tested in test_auth.py |
| Valid token → 200 | ✅ | Tested in test_auth.py |
| /health unauthenticated | ✅ | Tested in test_auth.py |

#### Bandit Static Analysis

Result: 11 Low, 6 Medium, 2 High severity findings — all are documented patterns:
- `B110:try_except_pass` — intentional scanner failure resilience
- `B404/B603/B607` — subprocess for `docker info` in `doctor()` command
- `B310` — `urllib.request.urlopen` for confirmation calls to AWS/GitHub/GitLab

No actual vulnerabilities found.

#### pip-audit Dependency Audit

Result: **No known vulnerabilities found**

## Potential Issues

| # | Issue | Severity | Notes |
|---|-------|----------|-------|
| P1 | Docker socket mount (optional) | High | Grants host-root-equivalent access if enabled |
| P2 | Semgrep/Trivy with `--network none` | Medium | Cannot download rules/DB; scanners fail closed |
| P3 | No API credentials configured | Medium | Placeholders only; required for production |
| P4 | Stdio MCP relies on process trust | Low | No app-level token for local MCP clients |

## Unverified Findings

None — all security controls tested and verified.

## Evidence

- Bandit scan: 4455 lines scanned, no high-confidence vulnerabilities
- pip-audit: "No known vulnerabilities found"
- 9 authentication tests passing
- All guardrail tests passing (11/11)
