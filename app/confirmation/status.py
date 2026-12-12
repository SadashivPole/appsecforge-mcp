"""Unified finding statuses for AppSecForge-MCP (F6/F7).

Single StrEnum used by confirmer, verifier, DB, and API.
"""
from __future__ import annotations

from enum import StrEnum


class FindingStatus(StrEnum):
    OPEN = "open"
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    UNCONFIRMED = "unconfirmed"
    FIXED = "fixed"
    RESOLVED = "resolved"
    STILL_PRESENT = "still_present"
    CANNOT_VERIFY = "cannot_verify"


# Backward-compatible string aliases for code that still uses bare strings
OPEN = FindingStatus.OPEN
CONFIRMED = FindingStatus.CONFIRMED
FALSE_POSITIVE = FindingStatus.FALSE_POSITIVE
UNCONFIRMED = FindingStatus.UNCONFIRMED
FIXED = FindingStatus.FIXED
RESOLVED = FindingStatus.RESOLVED
STILL_PRESENT = FindingStatus.STILL_PRESENT
CANNOT_VERIFY = FindingStatus.CANNOT_VERIFY

__all__ = [
    "FindingStatus",
    "OPEN",
    "CONFIRMED",
    "FALSE_POSITIVE",
    "UNCONFIRMED",
    "FIXED",
    "RESOLVED",
    "STILL_PRESENT",
    "CANNOT_VERIFY",
]
