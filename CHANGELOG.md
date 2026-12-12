# Changelog

All notable changes to AppSecForge-MCP will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [4.0.0] - 2026-12-12

### Added
- `app/config.py` — pydantic-settings configuration with `APPSECFORGE_*` env prefix
- `app/guardrails/output_filter.py` — Last-line redaction for all output paths
- `app/confirmation/status.py` — Unified `FindingStatus` StrEnum
- `app/engine/correlator.py` — Fingerprint-based deduplication, cross-tool overlap detection
- `app/reporters/sbom_reporter.py` — Trivy-native CycloneDX/SPDX SBOM generation
- `app/guardrails/audit_logger.py` — Thread-safe NDJSON audit log with rotation
- `app/scanners/base.py` — `build_docker_cmd()` container hardening helper
- `pyproject.toml` — PEP 621 packaging with console scripts
- `docs/REMEDIATION_LOG.md` — Complete remediation log v3.3.0 → v4.0.0

### Changed
- `app/schemas.py` — Extended `Finding` with `uid`, `rule_id`, `fingerprint`, `sources`, `confidence`, `status`, `package`, `installed_version`, `fixed_version`, `cvss`, `secret_fingerprint`
- `app/db/history.py` — Context-managed connections, WAL mode, `schema_version`, full-fidelity findings, pagination, fingerprint dedup
- `app/guardrails/scope_policy.py` — `resolve_scan_target()`, fail-closed URL validation (no DNS resolution), `rewrite_for_docker()`, `PolicyViolationError` with reason codes
- `app/guardrails/sanitizer.py` — NFKC normalization, control char stripping, expanded secret patterns, stricter masking (prefix only, never >= 25%), `scrub_finding()`
- `app/scanners/sast_scanner.py` — Uses `check_id` with `rule_id` fallback, human title from metadata, surfaces `errors[]`
- `app/scanners/secrets_scanner.py` — Verified flag → CRITICAL/HIGH severity, `--no-verification` default, never stores `Raw`/`RawV2`, keyed HMAC secret fingerprint
- `app/scanners/dast_scanner.py` — Report read inside temp dir block, `ScannerError` on missing, `ok_exit_codes=(0,1,2)`, CWE normalization, `--add-host` on Linux
- `app/scanners/base.py` — `_run_docker()` accepts `ok_exit_codes`, timeout container cleanup
- `app/mcp_server.py` — `main()` with stdio/http transport, scan tools return `{scan_id,target,partial,scanners,findings}`, output safety with `untrusted_evidence`
- `app/api/main.py` — v4 with Bearer token auth, Pydantic `ScanRequest`, JSON body, output filtering, report streaming
- `app/cli.py` — `scan`, `dast`, `sbom`, `verify-scan`, `confirm`, `diff`, `list`, `show`, `doctor` commands
- `app/confirmation/confirmer.py` — `confirm_findings()` returns `list[ConfirmationResult]`, `apply_confirmations()` returns pairs
- `app/confirmation/verifier.py` — `verify_scan()` runs scanners once per target, matches by fingerprint
- All reporters — Atomic write via temp file + rename, formula injection neutralization, XML/HTML escaping

### Removed
- `_require_auth` decorator from MCP server (stdio has no app-level token)
- Custom live credential verification (AWS STS, GitHub, GitLab) from default path
- DNS resolution from URL validation (fail closed)
- `-m 0` from ZAP scanner (suspect flag)
- Unpinned `:latest` Docker image references

### Fixed
- F1: MCP server exits immediately; no `main()`; bare list returns
- F2: DAST reads report outside temp dir (returns `[]` on failure)
- F3: Semgrep uses `rule_id`, title is `semgrep-rule`
- F4: TruffleHog severity ignores `Verified`, stores `Raw`
- F5: Hardcoded `D:/` paths, always-true assertions
- F6: `apply_confirmations` type mismatch, no persistence
- F7: `verify` CLI after `__main__` guard, matches by line number
- F8: DB missing columns, no schema version, `get_scan` loses fields
- F9: Scanner failures look like clean scans
- S1: No API auth, query params for POST
- S2: `_decode_obfuscated` appends decoded text
- S3: DNS resolution rebinding window
- S4: No MCP `main()`, token scheme
- S6: No container hardening
- S7: ZAP `cweid` produces `"None"` string, `-m 0` suspect
- S8: Report safety (formula injection, XML escaping)
- S10: Audit log rotation, thread-safety

## [3.3.0] - 2026-12-10

### Added
- REST API (FastAPI) with `/scan`, `/scans`, `/scans/{scan_id}`, `/verify/{finding_id}`, `/findings/{finding_id}` endpoints
- `_require_auth` decorator on all MCP tools
- Parallel scanner execution via `ThreadPoolExecutor`

## [3.2.0] - 2026-12-09

### Added
- Remediation Verification — verify findings are actually fixed
- Finding lifecycle tracking (open, confirmed, false_positive, fixed)

## [3.1.0] - 2026-12-09

### Added
- Confirmation Engine — verify findings before they reach reports

## [3.0.0] - 2026-12-09

### Added
- SBOM reporter (CycloneDX + SPDX)

## [2.0.0] - 2026-12-09

### Added
- IP bypass hardening, SIEM audit logs, CI `--fail-on` gate, finding lifecycle

## [1.0.0] - 2026-12-09

### Added
- Initial release with 4 Docker scanners, 5 report formats, guardrails

[Unreleased]
- SARIF 2.1.0 schema validation (F13)
- Service layer (`app/services/`)
- GitHub Actions CI workflow
- Documentation rewrite (README, ARCHITECTURE, API, MCP, CONFIG, DECISIONS, THREAT_MODEL)
