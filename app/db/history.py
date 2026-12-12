"""SQLite scan history (Phase 3, extended v3.2/v3.3).

Stored strictly inside the project data directory. Compares scans to surface
new vs. fixed findings. Supports remediation verification lifecycle with
full-fidelity finding storage.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from app.config import get_settings
from app.guardrails.scope_policy import PolicyViolationError
from app.schemas import Finding

DB_PATH = Path(get_settings().data_dir) / "appsecforge.db"


def _conn() -> sqlite3.Connection:
    """Open a SQLite connection with sane defaults.

    Sets WAL mode, foreign keys, and a busy timeout. The connection is
    returned to the caller; the caller is responsible for closing it (or
    using :func:`transaction`).
    """
    c = sqlite3.connect(str(DB_PATH))
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("PRAGMA busy_timeout=5000")
    return c


@contextmanager
def transaction():
    """Context manager for a database transaction.

    Commits on success, rolls back on exception. Always closes the
    connection.
    """
    c = _conn()
    try:
        yield c
        c.commit()
    except Exception:
        c.rollback()
        raise
    finally:
        c.close()


def init_db() -> None:
    """Initialize the database schema and run migrations."""
    settings = get_settings()
    settings.data_dir.mkdir(parents=True, exist_ok=True)

    c = _conn()
    try:
        # Schema version tracking
        c.execute(
            """CREATE TABLE IF NOT EXISTS schema_version (
            version INTEGER PRIMARY KEY
        )"""
        )
        cur = c.execute("SELECT MAX(version) FROM schema_version")
        current = cur.fetchone()[0] or 0

        # Migration 0: initial schema
        if current < 1:
            c.execute(
                """CREATE TABLE IF NOT EXISTS runs (
                scan_id TEXT PRIMARY KEY,
                target TEXT NOT NULL,
                started_at TEXT NOT NULL,
                finished_at TEXT,
                status TEXT NOT NULL DEFAULT 'completed',
                partial INTEGER NOT NULL DEFAULT 0,
                tool_versions TEXT,
                findings_count INTEGER NOT NULL
            )"""
            )
            c.execute(
                """CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                uid TEXT UNIQUE,
                scan_id TEXT NOT NULL,
                tool TEXT NOT NULL,
                severity TEXT NOT NULL,
                title TEXT NOT NULL,
                description TEXT,
                file_path TEXT NOT NULL,
                line INTEGER,
                cwe TEXT,
                owasp_category TEXT,
                mitre_attack TEXT,
                status TEXT NOT NULL DEFAULT 'open',
                previous_status TEXT,
                status_changed_at TEXT,
                resolved_at TEXT,
                fingerprint TEXT,
                rule_id TEXT,
                sources TEXT,
                confidence TEXT,
                package TEXT,
                installed_version TEXT,
                fixed_version TEXT,
                cvss REAL,
                remediation TEXT,
                raw_evidence TEXT,
                FOREIGN KEY(scan_id) REFERENCES runs(scan_id)
            )"""
            )
            c.execute(
                "CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON findings(scan_id)"
            )
            c.execute(
                "CREATE INDEX IF NOT EXISTS idx_findings_fingerprint ON findings(fingerprint)"
            )
            c.execute(
                "CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status)"
            )
            c.execute(
                "CREATE INDEX IF NOT EXISTS idx_runs_started_at ON runs(started_at)"
            )
            c.execute("INSERT INTO schema_version(version) VALUES (1)")

        c.commit()
    finally:
        c.close()


def _finding_row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
    """Convert a findings row to a dict, parsing JSON fields."""
    raw = row["raw_evidence"]
    evidence = json.loads(raw) if raw else {}
    return {
        "id": row["id"],
        "uid": row["uid"],
        "scan_id": row["scan_id"],
        "tool": row["tool"],
        "severity": row["severity"],
        "title": row["title"],
        "description": row["description"] or "",
        "file_path": row["file_path"],
        "line": row["line"],
        "cwe": row["cwe"],
        "owasp_category": row["owasp_category"],
        "mitre_attack": row["mitre_attack"],
        "status": row["status"],
        "previous_status": row["previous_status"],
        "resolved_at": row["resolved_at"],
        "fingerprint": row["fingerprint"],
        "rule_id": row["rule_id"],
        "sources": json.loads(row["sources"]) if row["sources"] else [],
        "confidence": row["confidence"],
        "package": row["package"],
        "installed_version": row["installed_version"],
        "fixed_version": row["fixed_version"],
        "cvss": row["cvss"],
        "remediation": row["remediation"] or "",
        "raw_evidence": evidence,
    }


def _generate_fingerprint(f: Finding) -> str:
    """Generate a deterministic fingerprint for a finding.

    Recipe: hash of (rule_id or title, normalized relative path,
    package+installed_version for deps, secret fingerprint for secrets,
    normalized snippet hash for SAST). Not the raw line number alone.
    """
    parts = [
        f.rule_id or f.title,
        f.file_path or "",
        f.package or "",
        f.installed_version or "",
    ]
    snippet = f.raw_evidence.get("snippet", "")
    if snippet:
        parts.append(snippet[:200])
    joined = "|".join(p for p in parts if p)
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()[:32]


def record_scan(scan_id: str, target: str, findings: list[Finding]) -> None:
    """Record a scan run and its findings.

    Validates ``scan_id`` at insert time (defense in depth against
    second-order path traversal via stored scan_id values in
    :func:`generate_report`).
    """
    if not re.match(r"^[a-zA-Z0-9_-]+$", scan_id):
        raise PolicyViolationError(f"Invalid scan_id (traversal attempt): {scan_id}")
    init_db()
    with transaction() as c:
        c.execute(
            """INSERT INTO runs(scan_id, target, started_at, findings_count)
               VALUES (?,?,?,?)""",
            (
                scan_id,
                target,
                datetime.now(timezone.utc).isoformat(),
                len(findings),
            ),
        )
        for f in findings:
            # Always generate fresh uid/fingerprint for this insert
            # (don't mutate the caller's Finding object)
            c.execute(
                """INSERT INTO findings(
                    scan_id, uid, tool, severity, title, description,
                    file_path, line, cwe, owasp_category, mitre_attack,
                    status, fingerprint, rule_id, sources, confidence,
                    package, installed_version, fixed_version, cvss,
                    remediation, raw_evidence
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    scan_id,
                    str(uuid.uuid4()),
                    f.tool,
                    f.severity,
                    f.title,
                    f.description,
                    f.file_path,
                    f.line,
                    f.cwe,
                    f.owasp_category,
                    f.mitre_attack,
                    f.status,
                    f.fingerprint or _generate_fingerprint(f),
                    f.rule_id,
                    json.dumps(f.sources),
                    f.confidence,
                    f.package,
                    f.installed_version,
                    f.fixed_version,
                    f.cvss,
                    f.remediation,
                    json.dumps(f.raw_evidence, default=str),
                ),
            )


def get_scan(scan_id: str) -> list[Finding]:
    """Return all findings for a scan, full-fidelity."""
    init_db()
    c = _conn()
    try:
        cur = c.execute(
            """SELECT uid,tool,severity,title,description,file_path,line,cwe,
                      owasp_category,mitre_attack,status,fingerprint,rule_id,
                      sources,confidence,package,installed_version,fixed_version,
                      cvss,remediation,raw_evidence
               FROM findings WHERE scan_id=?
               ORDER BY id""",
            (scan_id,),
        )
        rows = cur.fetchall()
    finally:
        c.close()
    findings = []
    for row in rows:
        findings.append(_row_to_finding(scan_id, row))
    return findings


def _row_to_finding(scan_id: str, row: sqlite3.Row) -> Finding:
    """Build a :class:`Finding` from a database row."""
    evidence = json.loads(row["raw_evidence"]) if row["raw_evidence"] else {}
    return Finding(
        id=f"{scan_id}:{row['tool']}:{row['title']}",
        uid=row["uid"],
        tool=row["tool"],
        severity=row["severity"],
        title=row["title"],
        description=row["description"] or "",
        file_path=row["file_path"],
        line=row["line"],
        cwe=row["cwe"],
        owasp_category=row["owasp_category"],
        mitre_attack=row["mitre_attack"],
        remediation=row["remediation"] or "",
        raw_evidence=evidence,
        fingerprint=row["fingerprint"],
        rule_id=row["rule_id"],
        sources=json.loads(row["sources"]) if row["sources"] else [],
        confidence=row["confidence"],
        package=row["package"],
        installed_version=row["installed_version"],
        fixed_version=row["fixed_version"],
        cvss=row["cvss"],
        status=row["status"],
    )


def update_finding_status(finding_id: int, status: str) -> bool:
    """Update the ``status`` of a finding row by its SQLite ``id``.

    Valid statuses: ``open``, ``confirmed``, ``false_positive``, ``fixed``,
    ``resolved``, ``still_present``, ``unconfirmed``, ``cannot_verify``.
    Returns True if a row was updated, False otherwise.
    """
    valid = {
        "open", "confirmed", "false_positive", "fixed",
        "resolved", "still_present", "unconfirmed", "cannot_verify",
    }
    if status not in valid:
        raise ValueError(f"Invalid status: {status}. Must be one of {sorted(valid)}")
    c = _conn()
    try:
        cur = c.execute("SELECT status FROM findings WHERE id=?", (finding_id,))
        row = cur.fetchone()
        if not row:
            return False
        previous_status = row["status"]
        resolved_at = None
        if status in ("resolved", "fixed") and previous_status not in (
            "resolved", "fixed",
        ):
            resolved_at = datetime.now(timezone.utc).isoformat()
        cur = c.execute(
            """UPDATE findings SET status=?, previous_status=?, resolved_at=?
               WHERE id=?""",
            (status, previous_status, resolved_at, finding_id),
        )
        updated = cur.rowcount > 0
        c.commit()
        return updated
    finally:
        c.close()


def get_finding_status(finding_id: int) -> Optional[str]:
    """Return the current ``status`` of a finding, or None if not found."""
    c = _conn()
    try:
        cur = c.execute("SELECT status FROM findings WHERE id=?", (finding_id,))
        row = cur.fetchone()
    finally:
        c.close()
    return row["status"] if row else None


def list_scans(
    limit: int = 50, offset: int = 0
) -> list[dict[str, Any]]:
    """List scan runs, newest first, with pagination."""
    init_db()
    c = _conn()
    try:
        cur = c.execute(
            """SELECT scan_id, target, started_at, findings_count, status,
                      partial, tool_versions
               FROM runs ORDER BY started_at DESC LIMIT ? OFFSET ?""",
            (limit, offset),
        )
        rows = cur.fetchall()
    finally:
        c.close()
    return [
        {
            "scan_id": r["scan_id"],
            "target": r["target"],
            "started_at": r["started_at"],
            "findings_count": r["findings_count"],
            "status": r["status"],
            "partial": bool(r["partial"]),
            "tool_versions": json.loads(r["tool_versions"])
            if r["tool_versions"]
            else {},
        }
        for r in rows
    ]


def list_findings(
    scan_id: str,
    severity: Optional[str] = None,
    status: Optional[str] = None,
    limit: int = 50,
    offset: int = 0,
) -> list[Finding]:
    """List findings for a scan, with optional filtering and pagination."""
    init_db()
    c = _conn()
    try:
        query = (
            "SELECT tool,severity,title,description,file_path,line,cwe,"
            "owasp_category,mitre_attack,status,fingerprint,rule_id,"
            "sources,confidence,package,installed_version,fixed_version,"
            "cvss,remediation,raw_evidence FROM findings WHERE scan_id=?"
        )
        params: list[Any] = [scan_id]
        if severity:
            query += " AND severity=?"
            params.append(severity)
        if status:
            query += " AND status=?"
            params.append(status)
        query += " ORDER BY id LIMIT ? OFFSET ?"
        params.extend([limit, offset])
        cur = c.execute(query, params)
        rows = cur.fetchall()
    finally:
        c.close()
    return [_row_to_finding(scan_id, r) for r in rows]


def compare_scans(
    older_scan_id: str, newer_scan_id: str
) -> dict[str, list[dict[str, Any]]]:
    """Compare two scans by fingerprint.

    Returns dict with keys ``new``, ``fixed``, ``unchanged``, each a list of
    finding dicts.
    """
    older = {f.fingerprint: f for f in get_scan(older_scan_id) if f.fingerprint}
    newer = {f.fingerprint: f for f in get_scan(newer_scan_id) if f.fingerprint}
    new_keys = set(newer) - set(older)
    fixed_keys = set(older) - set(newer)
    unchanged_keys = set(older) & set(newer)
    return {
        "new": [_finding_dict(newer[k]) for k in new_keys],
        "fixed": [_finding_dict(older[k]) for k in fixed_keys],
        "unchanged": [_finding_dict(older[k]) for k in unchanged_keys],
    }


def _finding_dict(f: Finding) -> dict[str, Any]:
    return {
        "id": f.id,
        "uid": f.uid,
        "tool": f.tool,
        "severity": f.severity,
        "title": f.title,
        "file_path": f.file_path,
        "line": f.line,
        "cwe": f.cwe,
        "status": f.status,
        "fingerprint": f.fingerprint,
    }


def new_scan_id() -> str:
    return str(uuid.uuid4())


def verify_finding_in_db(finding_id: int, target_path: str) -> dict[str, Any]:
    """Verify a finding against the current state of ``target_path`` and update
    its status in the database.

    Returns a dict with the verification result including status, reason,
    and evidence.
    """
    from app.confirmation.confirmer import (
        CONFIRMED,
        FALSE_POSITIVE,
        UNCONFIRMED,
    )
    from app.confirmation.verifier import (
        CANNOT_VERIFY,
        RESOLVED,
        STILL_PRESENT,
        verify_finding,
    )

    # Get the finding from the database
    c = _conn()
    try:
        cur = c.execute(
            """SELECT scan_id, tool, severity, title, file_path, line, cwe,
                      mitre_attack, status, raw_evidence, fingerprint,
                      rule_id, sources, confidence, package,
                      installed_version, fixed_version, cvss
               FROM findings WHERE id=?""",
            (finding_id,),
        )
        row = cur.fetchone()
    finally:
        c.close()

    if not row:
        return {"error": f"Finding {finding_id} not found"}

    (
        scan_id,
        tool,
        severity,
        title,
        file_path,
        line,
        cwe,
        mitre_attack,
        status,
        raw,
        _fingerprint,
        _rule_id,
        _sources,
        _confidence,
        _package,
        _installed_version,
        _fixed_version,
        _cvss,
    ) = row

    # Reconstruct Finding object
    evidence = json.loads(raw) if raw else {}
    finding = Finding(
        id=f"{scan_id}:{tool}:{title}",
        tool=tool,
        severity=severity,
        title=title,
        description="",
        file_path=file_path,
        line=line,
        cwe=cwe,
        owasp_category=None,
        mitre_attack=mitre_attack,
        remediation="",
        raw_evidence=evidence,
        fingerprint=row["fingerprint"],
        rule_id=row["rule_id"],
        sources=json.loads(row["sources"]) if row["sources"] else [],
        confidence=row["confidence"],
        package=row["package"],
        installed_version=row["installed_version"],
        fixed_version=row["fixed_version"],
        cvss=row["cvss"],
        status=row["status"],
    )

    # Run verification
    result = verify_finding(finding, target_path)

    # Map verifier status to DB status
    status_map = {
        RESOLVED: "resolved",
        STILL_PRESENT: "still_present",
        CANNOT_VERIFY: "unconfirmed",
    }
    new_status = status_map.get(result.status, "unconfirmed")

    # Update the database
    update_finding_status(finding_id, new_status)

    return {
        "finding_id": finding_id,
        "previous_status": status,
        "new_status": new_status,
        "verification_status": result.status,
        "reason": result.reason,
        "evidence": result.evidence,
    }

