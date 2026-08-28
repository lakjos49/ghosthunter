"""Filename-based heuristics: double extensions and unusual filenames.

Detection deliberately avoids relying on a simplistic "bad word list" as
the primary signal. Instead it looks at structural properties of the
filename that are commonly abused to disguise executables.
"""
from __future__ import annotations

import unicodedata

from .extensions import EXECUTABLE_FINAL_EXTENSIONS

# Unicode categories/points commonly abused to hide or reverse filenames
# (e.g. the Right-to-Left Override trick: "cod\u202eexe.pdf").
_SUSPICIOUS_UNICODE_CODEPOINTS = {
    "\u202e",  # RIGHT-TO-LEFT OVERRIDE
    "\u202d",  # LEFT-TO-RIGHT OVERRIDE
    "\u200e",  # LEFT-TO-RIGHT MARK
    "\u200f",  # RIGHT-TO-LEFT MARK
    "\u200b",  # ZERO WIDTH SPACE
    "\u200c",  # ZERO WIDTH NON-JOINER
    "\u200d",  # ZERO WIDTH JOINER
    "\ufeff",  # ZERO WIDTH NO-BREAK SPACE / BOM
}

MAX_REASONABLE_FILENAME_LENGTH = 100


def split_extensions(filename: str) -> list[str]:
    """Return all dot-separated suffix parts, e.g. 'a.pdf.exe' -> ['.pdf', '.exe']."""
    parts = filename.split(".")
    if len(parts) <= 1:
        return []
    return [f".{p}".lower() for p in parts[1:] if p]


def detect_double_extension(filename: str) -> tuple[bool, list[str], str | None]:
    """Detect multi-extension filenames like invoice.pdf.exe.

    Returns (is_double_extension, all_extensions, final_extension).
    """
    exts = split_extensions(filename)
    if len(exts) < 2:
        return False, exts, (exts[-1] if exts else None)
    final = exts[-1]
    return True, exts, final


def detect_filename_indicators(filename: str) -> list[str]:
    """Return a list of human-readable indicator strings for unusual filenames."""
    indicators: list[str] = []

    if len(filename) > MAX_REASONABLE_FILENAME_LENGTH:
        indicators.append("Unusually long filename")

    if any(cp in filename for cp in _SUSPICIOUS_UNICODE_CODEPOINTS):
        indicators.append("Hidden or directional Unicode character")

    # Control characters (non-printable) sprinkled into the name.
    if any(unicodedata.category(ch) == "Cc" for ch in filename):
        indicators.append("Embedded control character")

    stripped = filename.rstrip(" .")
    if stripped != filename:
        indicators.append("Trailing spaces or dots (extension-hiding trick)")

    is_double, exts, final_ext = detect_double_extension(filename)
    if is_double:
        indicators.append("Double extension")
        if final_ext in EXECUTABLE_FINAL_EXTENSIONS:
            indicators.append(f"Executable final extension ({final_ext})")

    # Very "random-looking" name: long run of hex-ish characters with no
    # vowels, common in dropped/renamed payloads. This is a weak signal.
    stem = filename.rsplit(".", 1)[0] if "." in filename else filename
    if len(stem) >= 16 and stem.isalnum() and not any(v in stem.lower() for v in "aeiou"):
        indicators.append("Random-looking filename (no vowels, alphanumeric)")

    return indicators
