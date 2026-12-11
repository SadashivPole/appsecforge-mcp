"""Human CLI for AppSecForge-MCP (Phase 4).

Usage:
    python -m app.cli scan <target> --formats md,sarif,pdf,docx,xlsx --fail-on HIGH
"""
from __future__ import annotations

import os
from concurrent.futures import ThreadPoolExecutor

import click

from app.confirmation.confirmer import confirm_findings, apply_confirmations, CONFIRMED, FALSE_POSITIVE, UNCONFIRMED
from app.db import history
from app.engine import correlator
from app.guardrails.scope_policy import PolicyViolationError, validate_path
from app.reporters import (
    docx_reporter, excel_reporter, markdown_reporter, pdf_reporter, sarif_reporter,
    sbom_reporter,
)
from app.scanners import deps_scanner, sast_scanner, secrets_scanner
from app.schemas import Finding
from app.confirmation.confirmer import confirm_findings, apply_confirmations, CONFIRMED, FALSE_POSITIVE, UNCONFIRMED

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
def scan(target, formats, fail_on, sbom):
    """Run secrets + SAST + dependency scans against TARGET and write reports."""
    target = os.path.abspath(target)
    try:
        validate_path(AUTHORIZED_ROOT, target)
    except PolicyViolationError as exc:
        click.secho(str(exc), fg="red")
        raise SystemExit(1)

    findings = correlator.correlate(
        _run_scanners_in_parallel(target)
    )
    scan_id = history.new_scan_id()
    history.record_scan(scan_id, target, findings)
    click.secho(f"Scan {scan_id}: {len(findings)} findings", fg="green")

    exit_code = _fail_on_check(findings, fail_on.upper())
    if exit_code == 1:
        click.secho(
            f"CI gate: findings at or above {fail_on} detected — exiting with code 1",
            fg="red",
        )

    os.makedirs(REPORT_DIR, exist_ok=True)
    for fmt in [f.strip() for f in formats.split(",") if f.strip()]:
        if fmt not in REPORTERS:
            click.secho(f"skipping unsupported format: {fmt}", fg="yellow")
            continue
        out = os.path.join(REPORT_DIR, f"{scan_id}.{fmt}")
        REPORTERS[fmt](findings, out)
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
def sbom_cmd(target, format):
    """Generate an SBOM (CycloneDX or SPDX) for TARGET."""
    target = os.path.abspath(target)
    try:
        validate_path(AUTHORIZED_ROOT, target)
    except PolicyViolationError as exc:
        click.secho(str(exc), fg="red")
        raise SystemExit(1)

    scan_id = history.new_scan_id()
    os.makedirs(REPORT_DIR, exist_ok=True)
    out = os.path.join(REPORT_DIR, f"{scan_id}.{format}")

    if format == "cyclonedx":
        sbom_reporter.generate_cyclonedx([], out, target)
    elif format == "spdx":
        sbom_reporter.generate_spdx([], out, target)
    else:
        click.secho(f"Unsupported SBOM format: {format}", fg="red")
        raise SystemExit(1)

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


if __name__ == "__main__":
    cli()


@cli.command()
@click.argument("scan_id")
@click.argument("finding_id", type=int)
@click.option(
    "--target",
    required=True,
    help="Target path or URL to re-scan for verification.",
)
def verify(scan_id: str, finding_id: int, target: str):
    """Verify a finding by re-scanning TARGET and update its status."""
    import re

    if not re.match(r"^[a-zA-Z0-9_-]+$", scan_id):
        click.secho(f"Invalid scan_id (traversal attempt): {scan_id}", fg="red")
        raise SystemExit(1)

    result = history.verify_finding_in_db(finding_id, target)

    if "error" in result:
        click.secho(result["error"], fg="red")
        raise SystemExit(1)

    status = result["new_status"]
    status_color = "green" if status == "resolved" else ("yellow" if status == "still_present" else "blue")

    click.secho(f"Verification complete for finding {finding_id}", fg="green")
    click.secho(f"  Previous status: {result['previous_status']}", fg="cyan")
    click.secho(f"  New status: {status}", fg=status_color)
    click.secho(f"  Verification: {result['verification_status']}", fg="cyan")
    click.secho(f"  Reason: {result['reason']}", fg="white")

    if result["evidence"]:
        click.secho(f"  Evidence:", fg="cyan")
        for k, v in result["evidence"].items():
            click.secho(f"    {k}: {v}", fg="white")
