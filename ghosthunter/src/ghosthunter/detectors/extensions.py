"""Extension-mismatch and suspicious-extension detection."""
from __future__ import annotations

from . import signatures

SUSPICIOUS_EXTENSIONS: dict[str, str] = {
    ".exe": "Executable",
    ".dll": "Executable",
    ".sys": "System",
    ".scr": "Executable",
    ".bat": "Script",
    ".cmd": "Script",
    ".ps1": "Script",
    ".vbs": "Script",
    ".vbe": "Script",
    ".js": "Script",
    ".jse": "Script",
    ".wsf": "Script",
    ".wsh": "Script",
    ".msi": "Installer",
    ".msp": "Installer",
    ".com": "Executable",
    ".cpl": "System",
    ".lnk": "Shortcut",
    ".hta": "Script",
}

# Final extensions in a double-extension filename that are treated as
# "immediately concerning" because they run code.
EXECUTABLE_FINAL_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse",
    ".wsf", ".wsh", ".msi", ".lnk", ".hta", ".com",
}


def classify_extension(extension: str) -> str | None:
    """Return a category label (Executable/Script/Installer/...) or None."""
    return SUSPICIOUS_EXTENSIONS.get(extension.lower())


def check_extension_mismatch(declared_extension: str, detected_type: str | None) -> bool:
    """True when the declared extension doesn't match the detected signature.

    Uses the accepted-pairings table so legitimately multi-extension
    formats (docx/zip, etc.) are not flagged.
    """
    if not detected_type or not declared_extension:
        return False
    return not signatures.is_extension_accepted(detected_type, declared_extension)
