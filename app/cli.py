"""Human CLI for AppSecForge-MCP (Phase 4).

Usage:
    python -m app.cli scan <target> --formats md,sarif,pdf,docx,xlsx
"""
from __future__ import annotations

import os

import click

from app.db import history
from app.engine import correlator
from app.guardrails.scope_policy import PolicyViolationError, validate_path
from app.reporters import (
    docx_reporter, excel_reporter, markdown_reporter, pdf_reporter, sarif_reporter,
)
from app.scanners import deps_scanner, sast_scanner, secrets_scanner

REPORTERS = {
    "md": markdown_reporter.generate,
    "sarif": sarif_reporter.generate,
    "pdf": pdf_reporter.generate,
    "docx": docx_reporter.generate,
    "xlsx": excel_reporter.generate,
}
REPORT_DIR = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "reports"))
AUTHORIZED_ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))


@click.group()
def cli():
    """AppSecForge-MCP security orchestration CLI."""


@cli.command()
@click.argument("target")
@click.option("--formats", default="md,sarif,pdf,docx,xlsx", show_default=True, help="Comma-separated report formats")
def scan(target, formats):
    """Run secrets + SAST + dependency scans against TARGET and write reports."""
    target = os.path.abspath(target)
    try:
        validate_path(AUTHORIZED_ROOT, target)
    except PolicyViolationError as exc:
        click.secho(str(exc), fg="red")
        raise SystemExit(1)

    findings = correlator.correlate(
        secrets_scanner.scan(target)
        + sast_scanner.scan(target)
        + deps_scanner.scan(target)
    )
    scan_id = history.new_scan_id()
    history.record_scan(scan_id, target, findings)
    click.secho(f"Scan {scan_id}: {len(findings)} findings", fg="green")

    os.makedirs(REPORT_DIR, exist_ok=True)
    for fmt in [f.strip() for f in formats.split(",") if f.strip()]:
        if fmt not in REPORTERS:
            click.secho(f"skipping unsupported format: {fmt}", fg="yellow")
            continue
        out = os.path.join(REPORT_DIR, f"{scan_id}.{fmt}")
        REPORTERS[fmt](findings, out)
        click.secho(f"  wrote {out}", fg="cyan")


if __name__ == "__main__":
    cli()
