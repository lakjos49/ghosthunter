"""Small Windows-specific helpers, guarded so the tool remains importable
(for development and testing) on non-Windows platforms.
"""
from __future__ import annotations

import os
import sys


def is_windows() -> bool:
    return sys.platform.startswith("win")


def expand_windows_env_vars(path: str) -> str:
    """Expand %VAR% style environment variables in a path string."""
    return os.path.expandvars(path)


def common_windows_locations() -> dict[str, str]:
    """Return a best-effort map of common Windows location names to paths.

    On non-Windows systems this returns expanded values based on whatever
    environment variables happen to exist, purely so the rest of the tool
    can run during development.
    """
    home = os.path.expanduser("~")
    return {
        "Downloads": os.path.join(home, "Downloads"),
        "Temp": os.environ.get("TEMP", os.environ.get("TMP", "/tmp")),
        "AppData": os.environ.get("APPDATA", os.path.join(home, "AppData", "Roaming")),
        "LocalAppData": os.environ.get("LOCALAPPDATA", os.path.join(home, "AppData", "Local")),
        "Startup": os.path.join(
            os.environ.get("APPDATA", os.path.join(home, "AppData", "Roaming")),
            "Microsoft", "Windows", "Start Menu", "Programs", "Startup",
        ),
    }
