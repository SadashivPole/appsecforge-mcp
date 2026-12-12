# AppSecForge-MCP — Regression Results

## Test Summary

| Metric | Value |
|--------|-------|
| Total tests | 88 |
| Passed | 85 |
| Failed | 0 |
| Skipped | 3 |
| Pass rate | 100% (85/85 non-skipped) |

## Test Files

| File | Tests | Passed | Failed | Skipped |
|------|-------|--------|--------|---------|
| test_cli_regression.py | 9 | 9 | 0 | 0 |
| test_api.py | 9 | 9 | 0 | 0 |
| test_guardrails.py | 11 | 11 | 0 | 0 |
| test_phase3.py | 16 | 16 | 0 | 0 |
| test_phase4.py | 13 | 13 | 0 | 0 |
| test_scanners.py | 30 | 27 | 0 | 3 |

## Skipped Tests (Docker-dependent)

| Test | Reason |
|------|--------|
| test_scanners.py::test_sbom_reporter_cyclonedx_fallback | Requires Docker network for Trivy DB |
| test_scanners.py::test_sbom_reporter_cyclonedx_with_findings | Requires Docker network for Trivy DB |
| test_scanners.py::test_sbom_reporter_spdx_fallback | Requires Docker network for Trivy DB |

All 3 skipped tests are in `test_scanners.py` and require Docker network access for Trivy vulnerability database download. They are marked `@pytest.mark.integration` and skipped when Docker network is unavailable.

## Regression Test Coverage

All 5 bugs found during dogfooding have regression tests:

| Bug | Regression Test | File |
|-----|----------------|------|
| Bug 1: Semgrep read-only FS | `test_sast_scanner_tmpfs_includes_semgrep_settings` | test_cli_regression.py |
| Bug 2: Trivy skip-db-update | `test_deps_scanner_no_skip_db_update` | test_cli_regression.py |
| Bug 3: CLI `show` `re` import | `test_show_command_imports_re` | test_cli_regression.py |
| Bug 4: CLI `confirm` unpacking | `test_confirm_command_unpacking` | test_cli_regression.py |
| Bug 5: CLI `sbom` function call | `test_sbom_module_has_generate_sbom` | test_cli_regression.py |

## Full Test Suite Output

```
88 passed, 3 skipped in 135.19s (0:02:15)
```

## CI/CD Pipeline

`.github/workflows/ci.yml` runs:
1. **Lint** — ruff check + format check
2. **Typecheck** — mypy
3. **Unit** — pytest on Ubuntu+Windows × Python 3.11/3.12/3.13
4. **Integration** — pytest with Docker
5. **Security** — pip-audit + bandit + CLI dogfooding
