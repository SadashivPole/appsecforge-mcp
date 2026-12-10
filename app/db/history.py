"""SQLite scan history (Phase 3).

Stored strictly inside the project directory (appsecforge.db).
Compares scans to surface new vs. fixed findings.
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Optional

from app.guardrails.scope_policy import PolicyViolationError
from app.schemas import Finding

DB_PATH = "D:/projects/appsecforge-mcp/appsecforge.db"


def _conn():
    return sqlite3.connect(DB_PATH)


def init_db() -> None:
    c = _conn()
    c.execute(
        """CREATE TABLE IF NOT EXISTS runs (
        scan_id TEXT PRIMARY KEY,
        target TEXT NOT NULL,
        started_at TEXT NOT NULL,
        findings_count INTEGER NOT NULL
    )"""
    )
    c.execute(
        """CREATE TABLE IF NOT EXISTS findings (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id TEXT NOT NULL,
        tool TEXT NOT NULL,
        severity TEXT NOT NULL,
        title TEXT NOT NULL,
        file_path TEXT NOT NULL,
        line INTEGER,
        cwe TEXT,
        mitre_attack TEXT,
        status TEXT NOT NULL DEFAULT 'open',
        raw_evidence TEXT,
        FOREIGN KEY(scan_id) REFERENCES runs(scan_id)
    )"""
    )
    c.commit()
    c.close()


def record_scan(scan_id: str, target: str, findings: list[Finding]) -> None:
    # Validate scan_id at insert time (defense in depth against second-order
    # path traversal via stored scan_id values in generate_report).
    if not re.match(r"^[a-zA-Z0-9_-]+$", scan_id):
        raise PolicyViolationError(f"Invalid scan_id (traversal attempt): {scan_id}")
    init_db()
    c = _conn()
    c.execute(
        "INSERT INTO runs(scan_id, target, started_at, findings_count) VALUES (?,?,?,?)",
        (scan_id, target, datetime.now(timezone.utc).isoformat(), len(findings)),
    )
    for f in findings:
        c.execute(
            "INSERT INTO findings(scan_id, tool, severity, title, file_path, line, cwe, mitre_attack, status, raw_evidence) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (
                scan_id,
                f.tool,
                f.severity,
                f.title,
                f.file_path,
                f.line,
                f.cwe,
                f.mitre_attack,
                "open",
                json.dumps(f.raw_evidence, default=str),
            ),
        )
    c.commit()
    c.close()


def get_scan(scan_id: str) -> list[Finding]:
    c = _conn()
    cur = c.execute(
        "SELECT tool,severity,title,file_path,line,cwe,mitre_attack,status,raw_evidence FROM findings WHERE scan_id=?",
        (scan_id,),
    )
    rows = cur.fetchall()
    c.close()
    findings = []
    for tool, severity, title, file_path, line, cwe, mitre, status, raw in rows:
        findings.append(
            Finding(
                id=f"{scan_id}:{tool}:{title}",
                tool=tool,
                severity=severity,  # type: ignore[assignment]
                title=title,
                description="",
                file_path=file_path,
                line=line,
                cwe=cwe,
                owasp_category=None,
                mitre_attack=mitre,
                remediation="",
                raw_evidence=json.loads(raw) if raw else {},
            )
        )
    return findings


def update_finding_status(finding_id: int, status: str) -> bool:
    """Update the ``status`` of a finding row by its SQLite ``id``.

    Valid statuses: ``open``, ``confirmed``, ``false_positive``, ``fixed``.
    Returns True if a row was updated, False otherwise.
    """
    valid = {"open", "confirmed", "false_positive", "fixed"}
    if status not in valid:
        raise ValueError(f"Invalid status: {status}. Must be one of {sorted(valid)}")
    c = _conn()
    cur = c.execute(
        "UPDATE findings SET status=? WHERE id=?", (status, finding_id)
    )
    updated = cur.rowcount > 0
    c.commit()
    c.close()
    return updated


def get_finding_status(finding_id: int) -> Optional[str]:
    """Return the current ``status`` of a finding, or None if not found."""
    c = _conn()
    cur = c.execute("SELECT status FROM findings WHERE id=?", (finding_id,))
    row = cur.fetchone()
    c.close()
    return row[0] if row else None


def list_scans() -> list[dict]:
    c = _conn()
    cur = c.execute(
        "SELECT scan_id, target, started_at, findings_count FROM runs ORDER BY started_at DESC"
    )
    rows = cur.fetchall()
    c.close()
    return [{"scan_id": r[0], "target": r[1], "started_at": r[2], "findings_count": r[3]} for r in rows]


def compare_scans(older_scan_id: str, newer_scan_id: str) -> dict:
    older = {(f.file_path, f.line, f.title.lower()): f for f in get_scan(older_scan_id)}
    newer = {(f.file_path, f.line, f.title.lower()): f for f in get_scan(newer_scan_id)}
    new_keys = set(newer) - set(older)
    fixed_keys = set(older) - set(newer)
    return {
        "new": [newer[k] for k in new_keys],
        "fixed": [older[k] for k in fixed_keys],
    }


def new_scan_id() -> str:
    return str(uuid.uuid4())
