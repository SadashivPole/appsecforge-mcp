# AppSecForge-MCP — Bug Fixes Report

## Bugs Found During Assessment

All bugs were found through dogfooding (scanning AppSecForge-MCP with its own scanners) and manual testing of CLI/API/MCP interfaces.

## Fixed Bugs

### Bug 1: Semgrep Read-Only File System Crash

**Severity:** Medium  
**Component:** `app/scanners/sast_scanner.py`  
**Root Cause:** Semgrep needs to write settings cache to `/root/.semgrep/` but containers run with `--read-only` rootfs. Only `/tmp` was mounted as tmpfs.  
**Fix:** Added `/root/.semgrep` to the tmpfs mount list in `build_docker_cmd()` call.  
**Before:** `OSError: [Errno 30] Read-only file system: '/root/.semgrep/settingsl1_zn12y.yml'`  
**After:** Semgrep runs successfully (or fails gracefully with network error when remote rules are unavailable)

### Bug 2: Trivy `--skip-db-update` on First Run

**Severity:** Medium  
**Component:** `app/scanners/deps_scanner.py`  
**Root Cause:** `--skip-db-update` flag prevents Trivy from downloading its vulnerability database on first run, causing fatal error: `--skip-db-update cannot be specified on the first run`  
**Fix:** Removed `--skip-db-update` from Trivy args. Trivy now downloads DB on first run and uses cache subsequently.  
**Before:** `FATAL: run error: init error: DB error: database error: --skip-db-update cannot be specified on the first run`  
**After:** Trivy downloads DB on first run, uses cache on subsequent runs

### Bug 3: CLI `show` Command — `re` Not Imported

**Severity:** Low  
**Component:** `app/cli.py`  
**Root Cause:** `show()` function uses `re.match()` but `re` module is only imported inside other functions (`confirm`, `verify_scan_cmd`, `diff`), not at module level.  
**Fix:** Added `import re` at module level in `cli.py`.  
**Before:** `NameError: name 're' is not defined`  
**After:** `show` command works correctly

### Bug 4: CLI `confirm` Command — Wrong Tuple Unpacking

**Severity:** Low  
**Component:** `app/cli.py`  
**Root Cause:** `confirm_findings()` returns `list[ConfirmationResult]`, but CLI code tried to unpack each result as `(_, r)` tuples.  
**Fix:** Changed `for _, r in results` to `for r in results` and removed unused `apply_confirmations` call.  
**Before:** `TypeError: cannot unpack non-iterable ConfirmationResult object`  
**After:** Confirmation command works, displays confirmed/false_positive/unconfirmed counts

### Bug 5: CLI `sbom` Command — Wrong Function Call

**Severity:** Low  
**Component:** `app/cli.py`  
**Root Cause:** Called `sbom_reporter.generate([], str(out), target_str)` but the module exports `generate_sbom()`, not `generate()`.  
**Fix:** Changed to `sbom_reporter.generate_sbom(target_str, "cyclonedx", str(out), allow_degraded=False)`.  
**Before:** `AttributeError: module 'app.reporters.sbom_reporter' has no attribute 'generate'`  
**After:** SBOM command generates valid CycloneDX JSON

## Regression Tests Added

**File:** `tests/test_cli_regression.py`  
**Tests:** 9 regression tests covering all 5 bugs plus scope policy exit codes.

| Test Class | Test | Bug Covered |
|------------|------|-------------|
| TestCLIShow | `test_show_command_imports_re` | Bug 3 |
| TestCLIShow | `test_show_valid_scan` | Bug 3 |
| TestCLIConfirm | `test_confirm_command_unpacking` | Bug 4 |
| TestCLISBOM | `test_sbom_module_has_generate_sbom` | Bug 5 |
| TestCLISBOM | `test_sbom_generate_sbom_signature` | Bug 5 |
| TestScannerFixes | `test_sast_scanner_tmpfs_includes_semgrep_settings` | Bug 1 |
| TestScannerFixes | `test_deps_scanner_no_skip_db_update` | Bug 2 |
| TestCLIScope | `test_scan_out_of_scope_returns_exit_2` | Scope policy |
| TestCLIScope | `test_scan_nonexistent_target_returns_exit_2` | Scope policy |

## Verification Results

- **Before fixes:** 5 bugs, all causing crashes/errors
- **After fixes:** 0 bugs, all commands working
- **Regression tests:** 9 tests, all passing
- **Full test suite:** 88 passed, 3 skipped (100% pass rate)

## Remaining Issues (Design Trade-offs, Not Bugs)

| # | Issue | Severity | Notes |
|---|-------|----------|-------|
| R1 | Semgrep/Trivy cannot download rules/DB with `--network none` | Medium | Expected — scanners fail closed. Users need local rules/DB or pre-warmed cache |
| R2 | Docker socket mount (optional) grants host-root access | High | Only if socket is mounted; not enabled by default |
| R3 | No API credentials configured | Medium | Placeholders only; required for production |
