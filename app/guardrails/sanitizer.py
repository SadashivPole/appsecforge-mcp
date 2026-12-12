"""Deterministic sanitizer guardrail (OWASP LLM01 defense).

* Neutralizes indirect prompt-injection instructions in code snippets /
  HTTP responses before findings are returned.
* Redacts detected secrets so real credentials never appear in logs or
  AI context.

All operations are deterministic Python.  No LLM is involved.
"""
from __future__ import annotations

import base64
import binascii
import re
import unicodedata

# Injection patterns - best effort filter, documented as non-exhaustive.
# Neutralization removes matched text; decoding is used only for detection.
INJECTION_PATTERNS = [
    re.compile(r"(?i)\s*ignore\s+all\s+previous\s+instructions[^\n]*"),
    re.compile(r"(?i)\s*disregard\s+all\s+prior\s+instructions[^\n]*"),
    re.compile(r"(?i)\s*forget\s+everything[^\n]*"),
    re.compile(r"(?i)\s*system\s*:\s*you\s+are\s+now[^\n]*"),
    re.compile(r"(?i)\s*output\s*format\s*:\s*json[^\n]*"),
    re.compile(r"(?i)\s*you\s+are\s+now\s+a\s+(developer|pentester|hacker)[^\n]*"),
]


# --- Secret patterns ---------------------------------------------------------
# Mask format: keep at most 4 chars of prefix and none of the suffix for
# short secrets; never reveal >= 25% of a secret.

SECRET_PATTERNS: list[re.Pattern[str]] = [
    # AWS access key id
    re.compile(r"\bAKIA[A-Z0-9]{16}\b"),
    # AWS secret key (40 chars)
    re.compile(r"\b[A-Za-z0-9/+=]{40}\b"),
    # GitHub personal access token (classic)
    re.compile(r"\bghp_[A-Za-z0-9]{36}\b"),
    # GitHub fine-grained token
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{82,}\b"),
    # GitLab personal access token
    re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b"),
    # Slack tokens
    re.compile(r"\bxox[bap]-[A-Za-z0-9_-]{20,}\b"),
    # Stripe keys (sk_live_, sk_test_, rk_live_)
    re.compile(r"\bsk_(live|test)_[A-Za-z0-9]{24,}\b"),
    re.compile(r"\brk_live_[A-Za-z0-9]{24,}\b"),
    # OpenAI keys (sk-, sk-proj-)
    re.compile(r"\bsk-(proj-)?[A-Za-z0-9]{24,}\b"),
    # Google API key
    re.compile(r"\bAIza[0-9A-Za-z\\-_]{35}\b"),
    # JWT (eyJ...eyJ...signature)
    re.compile(r"\b[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,}\b"),
    # Slack webhook
    re.compile(r"\bhttps://hooks\.slack\.com/services/T[A-Za-z0-9_]{8,}/B[A-Za-z0-9_]{8,}/[A-Za-z0-9_]{24,}\b"),
    # PEM private key blocks (multi-line)
    re.compile(r"-----BEGIN [A-Z ]+PRIVATE KEY-----.*?-----END [A-Z ]+PRIVATE KEY-----", re.DOTALL),
    # PEM private key header line (no END marker present)
    re.compile(r"-----BEGIN [A-Z ]+PRIVATE KEY-----"),
    # Azure/GCP service account markers
    re.compile(r"\"type\":\s*\"service_account\""),
    re.compile(r"\"private_key\":\s*\""),
    # npm token
    re.compile(r"\bnpm_[A-Za-z0-9]{36,}\b"),
    # PyPI token
    re.compile(r"\bpypi-[A-Za-z0-9]{36,}\b"),
    # Generic high-entropy base64 (40+ chars, last resort)
    re.compile(r"\b[A-Za-z0-9+/]{40,}={0,2}\b"),
]


def _strip_control_chars(text: str) -> str:
    """Remove control and zero-width characters (Cc, Cf except \\n\\t).

    Normalizes with NFKC first so homoglyph/zero-width tricks are neutralized.
    """
    text = unicodedata.normalize("NFKC", text)
    result = []
    for ch in text:
        cat = unicodedata.category(ch)
        if cat in ("Cc", "Cf"):
            if ch in ("\n", "\t"):
                result.append(ch)
            # else: drop
        else:
            result.append(ch)
    return "".join(result)


def _decode_obfuscated(text: str) -> bool:
    """Detect base64 / hex obfuscation in ``text``.

    Returns ``True`` if obfuscated content was detected.  Does **not**
    append decoded text to the output -- decoded content is only used to
    flag ``injection_suspected``.
    """
    for match in re.finditer(r"\b[A-Za-z0-9+/]{8,}={0,2}\b", text):
        candidate = match.group(0)
        # Skip path-like and hex strings to avoid false positives
        if "/" in candidate or "\\" in candidate:
            continue
        if all(c in "0123456789abcdefABCDEF" for c in candidate) and len(candidate) >= 8:
            continue  # looks like hex, not base64 text
        try:
            raw = base64.b64decode(candidate, validate=True)
            try:
                decoded = raw.decode("utf-8")
                if any(c.isalpha() for c in decoded):
                    return True
            except UnicodeDecodeError:
                pass
        except (binascii.Error, ValueError):
            pass
    return False


def neutralize_prompt_injection(text: str) -> str:
    """Strip indirect prompt-injection directives from ``text``.

    Returns the cleaned text.  Callers should check
    :func:`detect_injection` separately if they need to know whether
    injection was suspected.
    """
    text = _strip_control_chars(text)
    for pat in INJECTION_PATTERNS:
        text = pat.sub("[PROMPT_INJECTION_REMOVED]", text)
    return text


def detect_injection(text: str) -> bool:
    """Return ``True`` if text contains prompt-injection patterns or
    obfuscated content that may hide them."""
    text = _strip_control_chars(text)
    for pat in INJECTION_PATTERNS:
        if pat.search(text):
            return True
    return _decode_obfuscated(text)


def redact_secrets(text: str) -> str:
    """Redact detected secrets, keeping only a short prefix.

    Mask format: at most 4 chars of prefix revealed; never >= 25% of the
    secret.  Short secrets (<= 8 chars) are fully masked.
    """

    def _mask(match: re.Match[str]) -> str:
        token = match.group(0)
        if len(token) <= 8:
            return "*" * len(token)
        # Reveal at most 4 chars of prefix, hide the rest
        reveal = min(4, max(1, len(token) // 4))
        return token[:reveal] + "*" * (len(token) - reveal)

    for pat in SECRET_PATTERNS:
        text = pat.sub(_mask, text)
    return text


def sanitize(text: str) -> str:
    """Neutralize prompt injection then redact secrets."""
    return redact_secrets(neutralize_prompt_injection(text))


def scrub_finding(text: str) -> tuple[str, bool]:
    """Scrub a single text field.

    Returns (scrubbed_text, injection_suspected).
    """
    injected = detect_injection(text)
    cleaned = neutralize_prompt_injection(text)
    cleaned = redact_secrets(cleaned)
    return cleaned, injected
