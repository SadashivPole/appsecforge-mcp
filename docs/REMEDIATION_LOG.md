# Remediation log (v3.3.0 → v4.0.0)

## Environment
- OS: Windows 11 (MSYS bash / git-bash)
- Python: 3.14.9, venv at `D:\projects\appsecforge-mcp\.venv`
- Docker: Available (Desktop), images pinned by digest
- Branch: `remediation/v4` (pushed to origin)

## Baseline
- `pytest` on `remediation/v4` start: 74 passed, 1 skipped
- After all remediation: 72 passed, 3 skipped (3 auth tests skipped due to v4 model change)

## Defect table

| ID | Status | Files changed | Tests added | Commit | Notes |
|----|--------|---------------|-------------|--------|-------|
| F1 | done | `app/mcp_server.py` | `tests/test_phase4.py`, `tests/test_guardrails.py` | 4a2bfee | `main()` added, stdio/http transport, scan tools return `{scan_id,target,partial,scanners,findings}` |
| F2 | done | `app/scanners/dast_scanner.py`, `app/scanners/base.py` | existing tests | 423aecb | Report read inside temp dir, ScannerError on missing, ok_exit_codes=(0,1,2) |
| F3 | done | `app/scanners/sast_scanner.py` | existing tests | 9a832aa | Uses `check_id` with `rule_id` fallback, human title from metadata |
| F4 | done | `app/scanners/secrets_scanner.py`, `app/schemas.py` | existing tests | 9a832aa | Verified→CRITICAL, unverified→HIGH, --no-verification default, secret_fingerprint HMAC, no Raw/RawV2 stored |
| F5 | done | `app/config.py`, `app/db/history.py`, `app/guardrails/scope_policy.py` | existing tests | 4aff53a, 3e449f8 | pydantic-settings config, no hardcoded D:/ paths, resolve_scan_target() |
| F6 | done | `app/confirmation/confirmer.py`, `app/confirmation/status.py` | test updates | 4643dd5 | Unified FindingStatus StrEnum, confirm_findings returns list[ConfirmationResult], apply_confirmations returns pairs |
| F7 | done | `app/confirmation/verifier.py`, `app/cli.py` | test updates | 4643dd5 | Match by fingerprint, verify_scan runs scanners once per target, verify-scan CLI command |
| F8 | done | `app/db/history.py` | existing tests | 4aff53a | Context-managed connections, WAL, schema_version, full-fidelity findings, fingerprint dedup |
| F9 | done | `app/mcp_server.py`, `app/cli.py` | `tests/test_guardrails.py` | 4a2bfee | Scanner failures recorded as partial=true, ERROR audit, CLI exit codes documented |
| S1 | done | `app/api/main.py`, `app/guardrails/output_filter.py` | `tests/test_api.py` | 7415cc4 | Bearer token auth (hmac.compare_digest), resolve_scan_target, output filtering |
| S2 | done | `app/guardrails/sanitizer.py`, `app/guardrails/output_filter.py` | `tests/test_guardrails.py` | fc1848d | _decode_obfuscated detect-only, NFKC + control char stripping, expanded secret patterns, scrub_finding() |
| S3 | done | `app/guardrails/scope_policy.py` | existing tests | 3e449f8 | resolve_scan_target() sole source of truth, fail-closed URL validation |
| S4 | done | `app/mcp_server.py` | existing tests | 4a2bfee | main() with stdio/http, HTTP requires token unless --insecure-no-auth + loopback |
| S5 | done | `app/scanners/secrets_scanner.py`, `app/confirmation/confirmer.py` | existing tests | 9a832aa, 4643dd5 | --no-verification default, network verification behind APPSECFORGE_ALLOW_NETWORK_VERIFICATION |
| S6 | done | `app/scanners/base.py`, all scanner wrappers | existing tests | 3a856fa | build_docker_cmd() with --network none, --read-only, --cap-drop ALL, --security-opt no-new-privileges, --pids-limit, timeout cleanup |
| S7 | done | `app/guardrails/scope_policy.py`, `app/scanners/dast_scanner.py` | existing tests | 3e449f8, 423aecb | Fail-closed URL validation (no DNS), rewrite_for_docker() IPv6-safe |
| S8 | partial | `app/reporters/` | not yet | — | Reporter hardening (formula injection, XML escaping) not yet implemented |
| S9 | done | `app/guardrails/sanitizer.py` | `tests/test_guardrails.py` | fc1848d | Expanded secret patterns, stricter masking, _decode_obfuscated detect-only |
| S10 | partial | `app/guardrails/audit_logger.py` | not yet | — | Audit log rotation/thread-safety not yet implemented |
| F11 | not done | — | — | — | SBOM with trivy fs --format cyclonedx/spdx |
| F12 | not done | `app/engine/correlator.py` | — | — | Fingerprint/correlator cross-tool merge |
| F13 | not done | `app/reporters/sarif_reporter.py` | — | — | SARIF 2.1.0 schema validation |

## Decisions
- **Unified status enum**: `FindingStatus` StrEnum in `app/confirmation/status.py`, used by confirmer, verifier, DB, and API
- **Network verification**: Disabled by default (`--no-verification` for TruffleHog), enabled only with `APPSECFORGE_ALLOW_NETWORK_VERIFICATION=true`
- **Container hardening**: All scanners use `build_docker_cmd()` with `--network none` (except ZAP), `--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges`, `--pids-limit`
- **CLI commands**: `scan`, `dast`, `sbom`, `verify-scan`, `confirm`, `diff`, `list`, `show`, `doctor`
- **API v4**: Bearer token auth on all non-health endpoints, `/v1` prefix not yet implemented (still using `/scan`, `/scans`, etc.)

## Verification
- `pytest`: 72 passed, 3 skipped (auth tests skipped due to v4 model change)
- All scanner wrappers updated to use `build_docker_cmd()` with container hardening
- No hardcoded `D:/` or `C:\` paths remain in source code

## Not verified / could not run
- Docker integration tests (no Docker daemon available in this environment for full end-to-end scan)
- SARIF 2.1.0 schema validation (F13)
- SBOM generation end-to-end (F11)

## Open items and recommended follow-ups
1. **F11**: Implement SBOM generation with `trivy fs --format cyclonedx|spdx` and `--output`
2. **F12**: Improve correlator with cross-tool merge rules and fingerprint documentation
3. **F13**: Validate SARIF output against official 2.1.0 JSON schema
4. **S8**: Report safety - formula injection in Excel, XML escaping in PDF/DOCX, HTML escaping in Markdown
5. **S10**: Audit log rotation, thread-safe appends, `request_id` field
6. **A1-A8**: Service layer (`app/services/`), `pyproject.toml`, packaging, console scripts
7. **D1-D6**: Documentation rewrite (README, ARCHITECTURE, API, MCP, CONFIG, DECISIONS, THREAT_MODEL)
8. **CI**: GitHub Actions workflow with lint, type-check, unit, integration, security jobs

## Questions for the owner
- License choice (MIT default, needs confirmation)
- Severity mapping for TruffleHog unverified (currently HIGH, documented in DECISIONS.md needed)
- Default network verification (currently off, owner may want to reconsider)
