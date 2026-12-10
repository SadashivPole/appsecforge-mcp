"""Deterministic sanitizer guardrail.

* Neutralizes indirect prompt-injection instructions in code snippets /
  HTTP responses before findings are returned.
* Redacts detected secrets (e.g. ``AKIA************MPLE``) so real
  credentials never appear in logs or AI context.
"""
from __future__ import annotations

import re

INJECTION_PATTERNS = [
    re.compile(r"(?i)\s*ignore\s+all\s+previous\s+instructions[^\n]*"),
    re.compile(r"(?i)\s*disregard\s+all\s+prior\s+instructions[^\n]*"),
    re.compile(r"(?i)\s*forget\s+everything[^\n]*"),
]

# AWS access key id: AKIA + 16 uppercase alnum -> AKIA************MPLE
SECRET_RE = re.compile(r"\bAKIA[A-Z0-9]{16}\b")


def neutralize_prompt_injection(text: str) -> str:
    """Strip indirect prompt-injection directives from ``text``."""
    for pat in INJECTION_PATTERNS:
        text = pat.sub("[PROMPT_INJECTION_REMOVED]", text)
    return text


def redact_secrets(text: str) -> str:
    """Redact detected secrets, keeping only a short prefix/suffix."""

    def _mask(match: re.Match[str]) -> str:
        token = match.group(0)
        return token[:4] + "*" * (len(token) - 8) + token[-4:]

    return SECRET_RE.sub(_mask, text)


def sanitize(text: str) -> str:
    """Neutralize prompt injection then redact secrets."""
    return redact_secrets(neutralize_prompt_injection(text))
