"""Utility helpers for ReconPulse."""

from __future__ import annotations

from datetime import datetime
import re
from typing import Any


DOMAIN_REGEX = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
    r"(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?$"
)


def get_timestamp() -> str:
    """Return a filesystem-safe UTC timestamp string."""
    return datetime.utcnow().strftime("%Y%m%d_%H%M%S")


def safe_print(message: Any) -> None:
    """Print output safely, handling unexpected encoding errors."""
    try:
        print(message)
    except UnicodeEncodeError:
        print(str(message).encode("ascii", "ignore").decode("ascii"))


def is_valid_target(target: str) -> bool:
    """Validate a target domain string using basic rules."""
    if not target:
        return False
    return DOMAIN_REGEX.match(target.strip()) is not None


def sanitize_target_for_filename(target: str) -> str:
    """Sanitize a domain so it can be safely used in file names."""
    sanitized = re.sub(r"[^A-Za-z0-9.-]", "_", target.strip().lower())
    return sanitized.rstrip(".")
