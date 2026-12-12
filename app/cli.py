"""Human CLI for AppSecForge-MCP (Phase 4).

Usage:
    python -m app.cli scan <target> --formats md,sarif,pdf,docx,xlsx --fail-on HIGH
"""
from __future__ import annotations

import os
from concurrent.futures import ThreadPoolExecutor

import click

from app.config import get_settings
from app.confirmation.confirmer import (
    confirm_findings,
    apply_confirmations,
    CONFIRMED,
    FALSE_POSITIVE,
    UNCONFIRMED,
)
from app.db import history
from app.engine import correlator
from app.guardrails.scope_policy import PolicyViolationError, resolve_scan_target, validate_url
from app.reporters import (
    docx_reporter,
    excel_reporter,
    markdown_reporter,
    pdf_reporter,
    sarif_reporter,
    sbom_reporter,
)
from app.scanners import dast_scanner, deps_scanner, sast_scanner, secrets_scanner
from app.schemas import Finding

settings = get_settings()

REPORTERS = {
    "md": markdown_reporter.generate,
    "sarif": sarif_reporter.generate,
    "pdf": pdf_reporter.generate,
    "docx": docx_reporter.generate,
    "xlsx": excel_reporter.generate,
}
REPORT_DIR = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "reports"))
AUTHORIZED_ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))

_SEVERITY_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def _run_scanners_in_parallel(target: str) -> list[Finding]:
    """Run secrets, SAST, and dependency scanners in parallel.

    Uses a thread pool so independent Docker scans execute concurrently,
    cutting wall-clock time roughly in half on multi-core hosts.
    """
    scanners = [
        ("secrets", secrets_scanner.scan),
        ("sast", sast_scanner.scan),
        ("deps", deps_scanner.scan),
    ]
    all_findings: list[Finding] = []
    with ThreadPoolExecutor(max_workers=3) as pool:
        futures = {
            pool.submit(fn, target): name for name, fn in scanners
        }
        for future in futures:
            try:
                all_findings.extend(future.result())
            except Exception as exc:
                name = futures[future]
                click.secho(
                    f"Scanner '{name}' failed: {exc}", fg="yellow"
                )
    return all_findings


def _fail_on_check(findings: list[Finding], threshold: str) -> int:
    """Return exit code 1 if any finding meets/exceeds ``threshold``, else 0."""
    if threshold == "NONE":
        return 0
    min_level = _SEVERITY_ORDER.get(threshold, 0)
    for f in findings:
        if _SEVERITY_ORDER.get(f.severity, 0) >= min_level:
            return 1
    return 0


@click.group()
def cli():
    """AppSecForge-MCP security orchestration CLI."""


@cli.command()
@click.argument("target")
@click.option("--formats", default="md,sarif,pdf,docx,xlsx", show_default=True, help="Comma-separated report formats")
@click.option(
    "--fail-on",
    default="NONE",
    type=click.Choice(["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"], case_sensitive=False),
    show_default=True,
    help="Exit with code 1 if any finding meets or exceeds this severity.",
)
@click.option(
    "--sbom",
    default=None,
    type=click.Choice(["cyclonedx", "spdx"], case_sensitive=False),
    show_default=True,
    help="Generate SBOM (CycloneDX or SPDX) alongside other reports.",
)
def scan(target, formats, fail_on, allow_partial=False, sbom=None):
    """Run secrets + SAST + dependency scans against TARGET and write reports."""
    try:
        resolved = resolve_scan_target(target)
        target_str = str(resolved)
    except PolicyViolationError as exc:
        click.secho(str(exc), fg="red")
        raise SystemExit(2)

    findings = correlator.correlate(
        _run_scanners_in_parallel(target_str)
    )
    scan_id = history.new_scan_id()
    history.record_scan(scan_id, target_str, findings)
    click.secho(f"Scan {scan_id}: {len(findings)} findings", fg="green")

    exit_code = _fail_on_check(findings, fail_on.upper())
    if exit_code == 1:
        click.secho(
            f"CI gate: findings at or above {fail_on} detected — exiting with code 1",
            fg="red",
        )

    out_dir = settings.data_dir / "reports"
    out_dir.mkdir(parents=True, exist_ok=True)
    for fmt in [f.strip() for f in formats.split(",") if f.strip()]:
        if fmt not in REPORTERS:
            click.secho(f"skipping unsupported format: {fmt}", fg="yellow")
            continue
        out = out_dir / f"{scan_id}.{fmt}"
        REPORTERS[fmt](findings, str(out))
        click.secho(f"  wrote {out}", fg="cyan")

    raise SystemExit(exit_code)


@cli.command()
@click.argument("target")
@click.option(
    "--format",
    default="cyclonedx",
    type=click.Choice(["cyclonedx", "spdx"], case_sensitive=False),
    show_default=True,
    help="SBOM format to generate.",
)
def sbom(target, format):
    """Generate an SBOM (CycloneDX or SPDX) for TARGET."""
    try:
        resolved = resolve_scan_target(target)
        target_str = str(resolved)
    except PolicyViolationError as exc:
        click.secho(str(exc), fg="red")
        raise SystemExit(2)

    scan_id = history.new_scan_id()
    out_dir = settings.data_dir / "reports"
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / f"{scan_id}.{format}"

    sbom_reporter.generate([], str(out), target_str)

    click.secho(f"SBOM {format}: {scan_id}", fg="green")
    click.secho(f"  wrote {out}", fg="cyan")


@cli.command()
@click.argument("scan_id")
def confirm(scan_id: str):
    """Confirm findings for a scan and update their status."""
    import re

    if not re.match(r"^[a-zA-Z0-9_-]+$", scan_id):
        click.secho(f"Invalid scan_id (traversal attempt): {scan_id}", fg="red")
        raise SystemExit(1)

    findings = history.get_scan(scan_id)
    if not findings:
        click.secho(f"No findings found for scan {scan_id}", fg="yellow")
        raise SystemExit(1)

    results = confirm_findings(findings)
    confirmed_findings = apply_confirmations(findings, results)

    confirmed_count = sum(1 for _, r in results if r.status == CONFIRMED)
    false_positive_count = sum(1 for _, r in results if r.status == FALSE_POSITIVE)
    unconfirmed_count = sum(1 for _, r in results if r.status == UNCONFIRMED)

    click.secho(f"Confirmation complete for scan {scan_id}", fg="green")
    click.secho(f"  Confirmed: {confirmed_count}", fg="green")
    click.secho(f"  False positives: {false_positive_count}", fg="yellow")
    click.secho(f"  Unconfirmed: {unconfirmed_count}", fg="blue")

    for f, r in results:
        status_color = "green" if r.status == CONFIRMED else ("red" if r.status == FALSE_POSITIVE else "blue")
        click.secho(
            f"  [{r.status.upper():13}] {f.title[:60]:60} [{f.file_path}:{f.line}]",
            fg=status_color,
        )


@cli.command(name="dast")
@click.argument("url")
@click.option("--spider-minutes", default=1, type=int, help="ZAP spider minutes")
def dast(url, spider_minutes):
    """Run ZAP baseline DAST scan against a local URL."""
    try:
        validate_url(url)
    except PolicyViolationError as exc:
        click.secho(str(exc), fg="red")
        raise SystemExit(2)

    try:
        findings = dast_scanner.scan(url, spider_minutes=spider_minutes)
    except Exception as exc:
        click.secho(f"DAST scan failed: {exc}", fg="red")
        raise SystemExit(3)

    findings = correlator.correlate(findings)
    scan_id = history.new_scan_id()
    history.record_scan(scan_id, url, findings)
    click.secho(f"DAST scan {scan_id}: {len(findings)} findings", fg="green")

    out_dir = settings.data_dir / "reports"
    out_dir.mkdir(parents=True, exist_ok=True)
    for fmt in ["md", "sarif"]:
        if fmt not in REPORTERS:
            continue
        out = out_dir / f"{scan_id}.{fmt}"
        REPORTERS[fmt](findings, str(out))
        click.secho(f"  wrote {out}", fg="cyan")


@cli.command(name="verify-scan")
@click.argument("scan_id")
@click.option(
    "--target",
    required=True,
    help="Target path or URL to re-scan for verification.",
)
def verify_scan_cmd(scan_id: str, target: str):
    """Verify all findings in a scan by re-scanning TARGET once."""
    if not re.match(r"^[a-zA-Z0-9_-]+$", scan_id):
        click.secho(f"Invalid scan_id (traversal attempt): {scan_id}", fg="red")
        raise SystemExit(1)

    from app.confirmation.verifier import verify_scan as vs
    result = vs(scan_id, target)

    if "error" in result:
        click.secho(result["error"], fg="red")
        raise SystemExit(1)

    click.secho(f"Verification complete for scan {scan_id}", fg="green")
    click.secho(f"  Target: {result['target']}", fg="cyan")

    for scanner, status in result.get("scanners", {}).items():
        click.secho(f"  Scanner {scanner}: {status}", fg="cyan")

    for r in result.get("results", []):
        status_color = "green" if r["new_status"] == "resolved" else (
            "yellow" if r["new_status"] == "still_present" else "blue"
        )
        click.secho(
            f"  [{str(r['new_status']).upper():13}] {r.get('finding_id', '?')}: {r['reason']}",
            fg=status_color,
        )


@cli.command(name="diff")
@click.argument("older_scan_id")
@click.argument("newer_scan_id")
def diff(older_scan_id: str, newer_scan_id: str):
    """Compare two scans by fingerprint: new, fixed, unchanged."""
    for sid in (older_scan_id, newer_scan_id):
        if not re.match(r"^[a-zA-Z0-9_-]+$", sid):
            click.secho(f"Invalid scan_id: {sid}", fg="red")
            raise SystemExit(1)

    comparison = history.compare_scans(older_scan_id, newer_scan_id)
    click.secho(f"Diff {older_scan_id} -> {newer_scan_id}", fg="green")
    click.secho(f"  New: {len(comparison['new'])}", fg="red")
    click.secho(f"  Fixed: {len(comparison['fixed'])}", fg="green")
    click.secho(f"  Unchanged: {len(comparison['unchanged'])}", fg="blue")


@cli.command(name="list")
def list_scans_cmd():
    """List all scan runs."""
    scans = history.list_scans()
    if not scans:
        click.secho("No scans found.", fg="yellow")
        return
    for s in scans:
        partial = " (partial)" if s.get("partial") else ""
        click.secho(
            f"  {s['scan_id']}  {s['started_at']}  {s['findings_count']} findings{partial}",
            fg="cyan",
        )


@cli.command(name="show")
@click.argument("scan_id")
def show(scan_id: str):
    """Show details and findings for a scan."""
    if not re.match(r"^[a-zA-Z0-9_-]+$", scan_id):
        click.secho(f"Invalid scan_id: {scan_id}", fg="red")
        raise SystemExit(1)

    findings = history.get_scan(scan_id)
    if not findings:
        click.secho(f"Scan {scan_id} not found or has no findings.", fg="yellow")
        raise SystemExit(1)

    click.secho(f"Scan {scan_id}: {len(findings)} findings", fg="green")
    for f in findings:
        click.secho(
            f"  [{f.severity}] {f.tool}: {f.title} [{f.file_path}:{f.line}]",
            fg="cyan",
        )


@cli.command(name="doctor")
def doctor():
    """Check system health: Python, Docker, images, data dir."""
    import subprocess

    click.secho("AppSecForge-MCP Doctor", fg="green", bold=True)

    import sys
    click.secho(f"  Python: {sys.version.split()[0]}", fg="cyan")

    try:
        proc = subprocess.run(["docker", "info", "--format", "{{.ServerVersion}}"],
                              capture_output=True, text=True, timeout=10)
        if proc.returncode == 0:
            click.secho(f"  Docker: {proc.stdout.strip()}", fg="green")
        else:
            click.secho(f"  Docker: not available", fg="red")
    except Exception:
        click.secho(f"  Docker: not available", fg="red")

    click.secho(f"  Data dir: {settings.data_dir}", fg="cyan")
    click.secho(f"  API token: {'set' if settings.api_token else 'not set (dev mode)'}", fg="cyan")
    click.secho(f"  Network verification: {'enabled' if settings.allow_network_verification else 'disabled'}", fg="cyan")


if __name__ == "__main__":
    cli()
