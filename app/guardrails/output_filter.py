"""Output filter guardrail (S2/S9).

Last-line redaction of secrets and untrusted content in every output path:
API responses, MCP responses, reports, and audit logs. Called at the
persistence layer and by every serializer.
"""
from __future__ import annotations

from typing import Any

from app.guardrails.sanitizer import detect_injection, neutralize_prompt_injection, redact_secrets

# Max length for any free-text field in output
MAX_FIELD_LENGTH = 2000
MAX_REMEDIATION_LENGTH = 1000


def _scrub_value(v: Any) -> Any:
    """Recursively scrub a value: redact secrets, strip injection, cap length."""
    if isinstance(v, str):
        # Detect injection first
        injected = detect_injection(v)
        if injected:
            v = "[PROMPT_INJECTION_REMOVED]"
        v = neutralize_prompt_injection(v)
        v = redact_secrets(v)
        if len(v) > MAX_FIELD_LENGTH:
            v = v[:MAX_FIELD_LENGTH] + "..."
        return v
    if isinstance(v, dict):
        return {k: _scrub_value(val) for k, val in v.items()}
    if isinstance(v, list):
        return [_scrub_value(item) for item in v]
    return v


def scrub_finding(finding_dict: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    """Scrub a finding dict (from model_dump()).

    Returns (scrubbed_dict, injection_suspected).
    All string values are redacted for secrets and neutralized for injection.
    """
    injection_suspected = False
    result = {}
    for k, v in finding_dict.items():
        if isinstance(v, str):
            injected = detect_injection(v)
            injection_suspected = injection_suspected or injected
            v = neutralize_prompt_injection(v)
            v = redact_secrets(v)
            if len(v) > MAX_FIELD_LENGTH:
                v = v[:MAX_FIELD_LENGTH] + "..."
        elif isinstance(v, dict):
            v, injected = scrub_finding(v)
            injection_suspected = injection_suspected or injected
        elif isinstance(v, list):
            v = [_scrub_value(item) for item in v]
        result[k] = v
    return result, injection_suspected
