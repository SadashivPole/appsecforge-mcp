# AppSecForge-MCP — Executive Summary

## Project Overview

**Project:** AppSecForge-MCP — Standalone security orchestration platform  
**Repository:** https://github.com/SadashivPole/appsecforge-mcp  
**Branch:** test/prelaunch-assessment  
**Version:** 4.0.0  
**Assessment Date:** 2026-12-12

## Executive Summary

AppSecForge-MCP is a standalone, framework-agnostic security orchestration platform
that unifies four containerized security scanners (TruffleHog, Semgrep, Trivy, OWASP ZAP)
through three interfaces: a Click-based CLI, a FastAPI REST API, and a FastMCP server.

All scanning, parsing, deduplication, severity scoring, secret redaction, and security
guardrails are **100% deterministic in Python** — no LLM decides if a vulnerability is real.

## Assessment Results

| Phase | Status | Result |
|-------|--------|--------|
| Integration Verification | Complete | All 5 Hermes Engineering Suite tools installed and validated |
| Project Discovery | Complete | Full project map created |
| Safe Testing | Complete | All tools tested within credential limitations |
| Bug Finding & Fixing | Complete | 5 bugs found, 5 bugs fixed, 0 remaining |
| Regression Testing | Complete | 88 tests passed, 3 skipped (100% pass rate) |

## Key Findings

### Confirmed Bugs (All Fixed)

1. **Semgrep read-only file system crash** — Semgrep needs write access to `/root/.semgrep/` but containers run `--read-only`. Fixed by adding `/root/.semgrep` as a tmpfs mount.

2. **Trivy `--skip-db-update` on first run** — Trivy fails when `--skip-db-update` is specified on first run (no DB exists yet). Fixed by removing the flag.

3. **CLI `show` command — `re` not imported** — `cli.py` uses `re.match()` in the `show` command but `re` is only imported inside other functions. Fixed by adding module-level `import re`.

4. **CLI `confirm` command — wrong tuple unpacking** — `confirm_findings()` returns `list[ConfirmationResult]`, but CLI tried to unpack as `(_, r)` tuples. Fixed by iterating directly.

5. **CLI `sbom` command — wrong function call** — Called `sbom_reporter.generate()` but the module has `generate_sbom()`. Fixed by calling the correct function.

### Design Trade-offs (Not Bugs)

- **Semgrep/Trivy with `--network none`**: Cannot download remote rules/DB. Expected behavior — scanners correctly fail and report errors rather than producing false "clean" results.

- **No API credentials configured**: Authentication tokens are placeholders only. Required for production deployment.

## Launch Readiness: **CONDITIONALLY READY**

The project is functionally complete with all tests passing. However, before production launch:

1. Configure `APPSECFORGE_API_TOKEN` for API/MCP HTTP transport
2. Pre-warm Trivy DB cache or use local Trivy DB for air-gapped environments
3. Provide local Semgrep rules for offline scanning (or allow network for remote rules)
4. Review Docker socket mounting — grants host-root-equivalent access if enabled

See `reports/prelaunch/LAUNCH_READINESS.md` for detailed checklist.
