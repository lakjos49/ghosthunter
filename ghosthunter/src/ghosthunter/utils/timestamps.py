"""Helpers for parsing --recent style time windows."""
from __future__ import annotations

import re


def parse_recent_window(value: str) -> float:
    """Parse a --recent value into hours.

    Accepts plain numbers ("24" -> 24 hours) or day-suffixed values
    ("7d" -> 168 hours).
    """
    value = value.strip().lower()
    match = re.fullmatch(r"(\d+(?:\.\d+)?)([hd]?)", value)
    if not match:
        raise ValueError(f"Invalid --recent value: {value!r} (expected e.g. '24' or '7d')")
    amount, unit = match.groups()
    amount = float(amount)
    if unit == "d":
        return amount * 24
    return amount
