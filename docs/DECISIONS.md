# Architecture Decisions

Every non-obvious choice in AppSecForge-MCP is documented here.

## Severity Mappings

### TruffleHog (Secrets)
- `Verified: true` → CRITICAL
- `Verified: false` → HIGH

**Reason:** Verified credentials have been confirmed active and pose immediate risk.

### Semgrep (SAST)
- `ERROR` → HIGH
- `WARNING` → MEDIUM
- `INFO` → LOW

**Reason:** Semgrep's own severity levels map naturally to our schema.

### Trivy (Dependencies)
- `CRITICAL` → CRITICAL
- `HIGH` → HIGH
- `MEDIUM` → MEDIUM
- `LOW` → LOW
- `UNKNOWN`/`NONE` → INFO

**Reason:** Trivy's CVSS-based severity is preserved.

### ZAP (DAST)
- `high` → CRITICAL
- `medium` → HIGH
- `low` → MEDIUM
- `informational`/`info` → LOW

**Reason:** ZAP's risk levels map naturally.

## Fingerprint Recipe

Deterministic hash for cross-scanner deduplication:

```
SHA256(rule_id_or_title | normalized_relative_path | package | installed_version | snippet[:200])[:32]
```

**Not** based on raw line number alone, since line numbers change between scans.

## Secret Handling

- TruffleHog runs with `--no-verification` by default (no outbound network calls with discovered credentials)
- Network verification is opt-in via `APPSECFORGE_ALLOW_NETWORK_VERIFICATION=true`
- Raw secrets (`Raw`/`RawV2`) are never stored
- Secret fingerprint is keyed HMAC-SHA256 (key generated once per data dir, mode 0600)
- All output paths redact secrets via `output_filter.py`

## Why Custom Live Verification Was Removed

The previous custom AWS/GitHub/GitLab live-validation code sent found credentials
to third parties and was unreliable. Replaced with:
1. TruffleHog `--no-verification` by default
2. Opt-in native TruffleHog verification via `--verify-secrets`
3. Clear warning that outbound requests with discovered credentials will be made

## Rate Limits

- Per-token in-memory rate limiting on API
- `MAX_CONCURRENT_SCANS` enforced with semaphore (excess → 429)

## Container Images

All Docker images pinned by digest (no `:latest`):
- `trufflesecurity/trufflehog@sha256:...`
- `returntocorp/semgrep@sha256:...`
- `aquasec/trivy@sha256:...`
- `zaproxy/zap-stable@sha256:...`

**Reason:** Supply-chain integrity — prevents rug-pull drift.
