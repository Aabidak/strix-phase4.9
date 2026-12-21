#!/usr/bin/env python3
"""
Portable path & credential-placeholder helpers for STRIX Phase 4.9 (CTF Student Edition).

Resolves STRIX_HOME dynamically from:
  1. $STRIX_HOME environment variable (if set)
  2. The repository / installation root containing this module
Never hardcodes a host username or machine-specific home directory.
"""
from __future__ import annotations

import os
import re
from pathlib import Path

_PLACEHOLDER_PATTERNS = (
    re.compile(r"^YOUR_[A-Z0-9_]+_HERE$", re.IGNORECASE),
    re.compile(r"^REPLACE_WITH_", re.IGNORECASE),
    re.compile(r"^PUT_YOUR_", re.IGNORECASE),
    re.compile(r"^CHANGE_ME", re.IGNORECASE),
    re.compile(r"^PASTE_YOUR_", re.IGNORECASE),
    re.compile(r"^<[^>]+>$"),
)


def get_strix_home() -> Path:
    env_home = os.environ.get("STRIX_HOME", "").strip()
    if env_home:
        return Path(env_home).expanduser().resolve()
    return Path(__file__).resolve().parent


STRIX_HOME: Path = get_strix_home()


def is_placeholder_secret(value: str | None) -> bool:
    """Return True if value is empty or an untouched template placeholder."""
    if not value or not isinstance(value, str):
        return True
    v = value.strip()
    if not v:
        return True
    for rx in _PLACEHOLDER_PATTERNS:
        if rx.match(v):
            return True
    if "YOUR_" in v.upper() and "_HERE" in v.upper():
        return True
    return False
