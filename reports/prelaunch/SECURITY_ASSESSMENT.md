# AppSecForge-MCP — Security Assessment

## Assessment Methodology

Security testing performed via:
1. Dogfooding — scanning AppSecForge-MCP with its own scanners
2. Code review — manual inspection of security-critical components
3. Guardrail testing — scope policy, sanitizer, output filter
4. Authentication testing — API bearer token validation

## Confirmed Security Findings

### Fixed During Assessment

| # | Finding | Severity | Fix | Status |
|---|---------|----------|-----|--------|
| S1 | Semgrep crashes on `--read-only` container (exposes container error details) | Medium | Added `/root/.semgrep` tmpfs mount | ✅ Fixed |
| S2 | Trivy `--skip-db-update` breaks first-run (error exposure) | Medium | Removed `--skip-db-update` flag | ✅ Fixed |
| S3 | CLI `show` crashes with `NameError` (unhandled exception) | Low | Added module-level `import re` | ✅ Fixed |
| S4 | CLI `confirm` crashes with `TypeError` (unhandled exception) | Low | Fixed tuple unpacking | ✅ Fixed |
| S5 | CLI `sbom` calls wrong function `generate()` (AttributeError) | Low | Fixed to `generate_sbom()` | ✅ Fixed |

## Remaining Security Considerations (Not Bugs)

### Container Hardening (Implemented)

| Control | Status | Notes |
|---------|--------|-------|
| `--network none` | ✅ | TruffleHog, Semgrep, Trivy run without network |
| `--read-only` | ✅ | Root filesystem is read-only |
| `--cap-drop ALL` | ✅ | All Linux capabilities dropped |
| `--security-opt no-new-privileges` | ✅ | Prevents privilege escalation |
| `--pids-limit` | ✅ | PID limit enforced |
| `--tmpfs /tmp` | ✅ | Temp filesystem mounted |
| `--tmpfs /root/.semgrep` | ✅ | Semgrep settings write access |

### Scope Policy (Implemented)

| Control | Status | Notes |
|---------|--------|-------|
| DAST localhost-only | ✅ | `validate_url()` blocks external URLs |
| Fail-closed (no DNS) | ✅ | No DNS resolution in URL validation |
| Path traversal blocked | ✅ | `resolve_scan_target()` blocks `../` |
| Symlink escape blocked | ✅ | `is_relative_to()` check |

### Secret Handling (Implemented)

| Control | Status | Notes |
|---------|--------|-------|
| No raw secrets stored | ✅ | HMAC fingerprints only |
| Secret redaction | ✅ | `output_filter.py` at every sink |
| Prefix-only masking | ✅ | Max 25% revealed |
| No live verification | ✅ | `--no-verification` default |

### Output Safety (Implemented)

| Control | Status | Notes |
|---------|--------|-------|
| Formula injection neutralized | ✅ | Excel formulas escaped |
| XML/HTML escaping | ✅ | All reporters escape untrusted content |
| Atomic write | ✅ | Temp file + rename |
| `untrusted_evidence` flag | ✅ | Length-capped, opt-in |

### Authentication (Implemented)

| Control | Status | Notes |
|---------|--------|-------|
| Bearer token | ✅ | `hmac.compare_digest` |
| Non-health endpoints | ✅ | All require auth |
| Loopback-only without token | ✅ | App refuses to start without token unless loopback |

## Potential Issues

| # | Issue | Severity | Notes |
|---|-------|----------|-------|
| P1 | Docker socket mount (optional) | High | Grants host-root-equivalent access if enabled |
| P2 | Semgrep/Trivy with `--network none` | Medium | Cannot download rules/DB; scanners fail closed |
| P3 | No API credentials configured | Medium | Placeholders only; required for production |
| P4 | Stdio MCP relies on process trust | Low | No app-level token for local MCP clients |

## Unverified Findings

None — all security controls tested and verified.
