"""Static text analysis for script files.

Scripts are read as text and scanned for suspicious static patterns only.
GhostHunter never executes, decodes, or evaluates any script content.
"""
from __future__ import annotations

import re
from pathlib import Path

from ..models import ScriptInfo

SCRIPT_EXTENSIONS = {".ps1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta"}

# (label, compiled pattern). Patterns are intentionally simple substring /
# regex indicators, not a claim of malicious behavior.
_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("Encoded PowerShell command", re.compile(r"-enc(odedcommand)?\b", re.IGNORECASE)),
    ("Dynamic code execution (IEX / Invoke-Expression)", re.compile(r"\bIEX\s*\(|Invoke-Expression", re.IGNORECASE)),
    ("Base64 payload decoding", re.compile(r"FromBase64String", re.IGNORECASE)),
    ("Network download function (DownloadString)", re.compile(r"DownloadString|DownloadFile", re.IGNORECASE)),
    ("Network object (WebClient)", re.compile(r"Net\.WebClient|WebClient\(\)", re.IGNORECASE)),
    ("Command-line download tool reference (curl)", re.compile(r"\bcurl\b", re.IGNORECASE)),
    ("Command-line download tool reference (wget)", re.compile(r"\bwget\b", re.IGNORECASE)),
    ("System utility often abused for downloads (certutil)", re.compile(r"\bcertutil\b", re.IGNORECASE)),
    ("System utility often abused for downloads (bitsadmin)", re.compile(r"\bbitsadmin\b", re.IGNORECASE)),
    ("Execution policy bypass", re.compile(r"-ExecutionPolicy\s+Bypass", re.IGNORECASE)),
    ("Hidden window flag", re.compile(r"-WindowStyle\s+Hidden|-w\s+hidden", re.IGNORECASE)),
    ("Obfuscated string concatenation", re.compile(r"(\+\s*['\"]){4,}")),
    ("WScript.Shell object", re.compile(r"WScript\.Shell", re.IGNORECASE)),
    ("ActiveXObject usage", re.compile(r"ActiveXObject", re.IGNORECASE)),
]

_MAX_READ_BYTES = 2_000_000  # cap reading for very large "script" files


def analyze_script(path: Path) -> ScriptInfo:
    """Read a script file as text and look for suspicious static indicators.

    This function never executes, evaluates, or decodes the script.
    """
    info = ScriptInfo()
    try:
        with open(path, "rb") as fh:
            raw = fh.read(_MAX_READ_BYTES)
        text = raw.decode("utf-8", errors="ignore")
        # PowerShell scripts are sometimes UTF-16 encoded.
        if "\x00" in text[:200]:
            text = raw.decode("utf-16", errors="ignore")
    except OSError as exc:
        info.error = str(exc)
        return info

    info.line_count = text.count("\n") + 1
    found: list[str] = []
    for label, pattern in _PATTERNS:
        if pattern.search(text):
            found.append(label)
    info.indicators = found
    return info
