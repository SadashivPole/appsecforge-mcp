# MCP Server Reference

AppSecForge-MCP exposes a FastMCP server accessible via stdio (default) or
HTTP transport.

## Transports

### Stdio (default)

```bash
python -m app.mcp_server
```

No application-level token (process trust). Suitable for local MCP clients
like Claude Desktop, Cursor, VS Code.

### HTTP

```bash
python -m app.mcp_server --transport http --host 127.0.0.1 --port 8000 --token <token>
```

Requires a bearer token unless `--insecure-no-auth` and loopback bind.

## Tools

### scan_secrets

Scan a directory for hardcoded secrets (TruffleHog).

**Parameters:**
- `target_path` (string): Path to scan (must be inside authorized root)
- `include_evidence` (boolean, default false): Include redacted evidence

**Returns:** `{scan_id, target, partial, scanners, findings}`

### scan_code

Scan source code for SAST issues (Semgrep).

**Parameters:**
- `target_path` (string)
- `include_evidence` (boolean, default false)

**Returns:** `{scan_id, target, partial, scanners, findings}`

### scan_dependencies

Scan dependencies for known vulnerabilities (Trivy).

**Parameters:**
- `target_path` (string)
- `include_evidence` (boolean, default false)

**Returns:** `{scan_id, target, partial, scanners, findings}`

### scan_web_local

Scan a local web application (OWASP ZAP baseline, localhost only).

**Parameters:**
- `url` (string): Target URL (localhost, 127.0.0.1, ::1, host.docker.internal)
- `include_evidence` (boolean, default false)

**Returns:** `{scan_id, target, partial, scanners, findings}`

### scan_all

Run all applicable scanners (secrets, SAST, dependencies) against a target.

**Parameters:**
- `target_path` (string)
- `include_evidence` (boolean, default false)

**Returns:** `{scan_id, target, partial, scanners, findings}`

### generate_report

Generate a report for a scan.

**Parameters:**
- `scan_id` (string): Alphanumeric/underscore/hyphen only
- `output_format` (string, default "md"): md, sarif, pdf, docx, xlsx
- `include_evidence` (boolean, default false)

**Returns:** Path to generated report file.

### list_scans

List scan runs, newest first.

**Parameters:** `limit` (default 50), `offset` (default 0)

### get_scan

Get scan details and findings.

**Parameters:** `scan_id` (string)

### get_findings

List findings for a scan with optional filtering.

**Parameters:** `scan_id`, `severity`, `status`, `limit`, `offset`

### diff_scans

Compare two scans by fingerprint: new, fixed, unchanged.

**Parameters:** `older_scan_id`, `newer_scan_id`

### verify_finding

Verify a finding by re-scanning its target.

**Parameters:** `finding_uid`, `target_path`

## Output Safety

Untrusted text fields are length-capped and returned inside an
`untrusted_evidence` field excluded by default. Pass
`include_evidence: true` to opt in.

## Client Configuration Examples

### Claude Desktop

```json
{
  "mcpServers": {
    "appsecforge": {
      "command": "python",
      "args": ["-m", "app.mcp_server"],
      "cwd": "/path/to/appsecforge-mcp"
    }
  }
}
```

### Cursor / VS Code

Add to MCP settings:
```json
{
  "servers": {
    "appsecforge": {
      "command": "python",
      "args": ["-m", "app.mcp_server", "--transport", "stdio"]
    }
  }
}
```
