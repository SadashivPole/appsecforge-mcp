"""Deterministic sanitizer guardrail.

* Neutralizes indirect prompt-injection instructions in code snippets /
  HTTP responses before findings are returned.
* Redacts detected secrets (e.g. ``AKIA************MPLE``) so real
  credentials never appear in logs or AI context.
"""
from __future__ import annotations

import base64
import binascii
import re

INJECTION_PATTERNS = [
    re.compile(r"(?i)\s*ignore\s+all\s+previous\s+instructions[^\n]*"),
    re.compile(r"(?i)\s*disregard\s+all\s+prior\s+instructions[^\n]*"),
    re.compile(r"(?i)\s*forget\s+everything[^\n]*"),
    re.compile(r"(?i)\s*system\s*:\s*you\s+are\s+now[^\n]*"),
    re.compile(r"(?i)\s*output\s*format\s*:\s*json[^\n]*"),
    re.compile(r"(?i)\s*you\s+are\s+now\s+a\s+(developer|pentester|hacker)[^\n]*"),
]

# Broad secret patterns: AWS, GitHub, GitLab, Slack, Stripe/OpenAI,
# private keys, and generic high-entropy base64 strings.
SECRET_PATTERNS = [
    re.compile(r"\bAKIA[A-Z0-9]{16}\b"),           # AWS access key id
    re.compile(r"\bghp_[A-Za-z0-9]{36}\b"),        # GitHub personal access token
    re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b"),   # GitLab personal access token
    re.compile(r"\bxox[bap]-[A-Za-z0-9_-]{20,}\b"), # Slack tokens
    re.compile(r"\bsk_[A-Za-z0-9]{20,}\b"),         # Stripe / OpenAI keys
    re.compile(r"-----BEGIN [A-Z ]+PRIVATE KEY-----"),  # PEM private keys
    re.compile(r"\b[A-Za-z0-9+/]{40,}={0,2}\b"),     # Generic high-entropy base64
]


def _decode_obfuscated(text: str) -> str:
    """Decode base64 / hex obfuscation so hidden payloads are revealed.

    Appends decoded text to the original so that pattern matching runs
    against both the raw and decoded forms.
    """
    decoded_parts: list[str] = []
    for match in re.finditer(r"\b[A-Za-z0-9+/]{8,}={0,2}\b", text):
        candidate = match.group(0)
        try:
            raw = base64.b64decode(candidate, validate=True)
            # Only keep if it looks like text (printable ASCII)
            try:
                decoded = raw.decode("utf-8")
                if any(c.isalpha() for c in decoded):
                    decoded_parts.append(decoded)
            except UnicodeDecodeError:
                pass
        except (binascii.Error, ValueError):
            pass
    if decoded_parts:
        return text + " " + " ".join(decoded_parts)
    return text


def neutralize_prompt_injection(text: str) -> str:
    """Strip indirect prompt-injection directives from ``text``.

    Runs a de-obfuscation pre-pass first so base64-encoded payloads are
    also matched.
    """
    text = _decode_obfuscated(text)
    for pat in INJECTION_PATTERNS:
        text = pat.sub("[PROMPT_INJECTION_REMOVED]", text)
    return text


def redact_secrets(text: str) -> str:
    """Redact detected secrets, keeping only a short prefix/suffix."""

    def _mask(match: re.Match[str]) -> str:
        token = match.group(0)
        if len(token) <= 8:
            return "*" * len(token)
        return token[:4] + "*" * (len(token) - 8) + token[-4:]

    for pat in SECRET_PATTERNS:
        text = pat.sub(_mask, text)
    return text


def sanitize(text: str) -> str:
    """Neutralize prompt injection then redact secrets."""
    return redact_secrets(neutralize_prompt_injection(text))
