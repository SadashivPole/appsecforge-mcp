# REST API Reference

AppSecForge-MCP exposes a v4 REST API built with FastAPI. Every endpoint
except `/health` requires authentication via `Authorization: Bearer <token>`.

## Base URL

```
http://127.0.0.1:8000
```

## Authentication

Obtain a token by setting `APPSECFORGE_API_TOKEN` environment variable before
starting the API server. Include it in every request:

```bash
curl -H "Authorization: Bearer <token>" http://127.0.0.1:8000/health
```

The app refuses to start without a token unless `APPSECFORGE_AUTH_DISABLED=true`
and the bind host is loopback.

## Endpoints

### GET /health

Health check. No authentication required.

**Response:**
```json
{"status": "healthy", "version": "4.0.0"}
```

### POST /scan

Run scanners against a target and write reports.

**Request body:**
```json
{
  "target": "tests/dummy_vuln_app",
  "scanners": "secrets,sast,deps",
  "formats": "md,sarif,pdf,docx,xlsx",
  "fail_on": "NONE",
  "allow_partial": false,
  "profile": null
}
```

**Response:**
```json
{
  "scan_id": "uuid-string",
  "target": "/resolved/absolute/path",
  "findings_count": 3,
  "exit_code": 0,
  "formats": "md,sarif,pdf,docx,xlsx",
  "reports_dir": "/app/.appsecforge/reports"
}
```

### GET /scans

List scan runs, newest first.

**Query params:** `limit` (default 50), `offset` (default 0)

**Response:** Array of scan objects.

### GET /scans/{scan_id}

Get scan details and findings.

**Response:**
```json
{
  "scan_id": "uuid-string",
  "target": "/path/to/target",
  "started_at": "2026-12-12T10:00:00Z",
  "findings_count": 3,
  "findings": [...]
}
```

### GET /scans/{scan_id}/findings

List findings for a scan with optional filtering.

**Query params:** `severity`, `status`, `limit`, `offset`

### GET /findings/{uid}

Get a specific finding by its stable UID.

### POST /scans/{scan_id}/confirm

Confirm all findings for a scan and update their statuses.

### POST /verify/{finding_id}

Verify a finding by re-scanning its target.

**Query param:** `target` (required)

### GET /scans/{scan_id}/reports/{fmt}

Stream a generated report file. Formats: `md`, `sarif`, `pdf`, `docx`, `xlsx`.

## Error Model

All errors return:
```json
{
  "error": {
    "code": 400,
    "message": "Human readable error message",
    "request_id": "uuid-string"
  }
}
```

No stack traces or absolute server paths are ever exposed in error bodies.

## Rate Limiting

Simple per-token in-memory rate limiting. Excess requests return 429.

## CORS

Disabled by default.
