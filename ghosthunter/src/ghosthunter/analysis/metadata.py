"""Basic file metadata collection: timestamps, attributes, MIME type."""
from __future__ import annotations

import datetime
import mimetypes
import os
import stat
import sys
from pathlib import Path


def _iso(ts: float) -> str:
    return datetime.datetime.fromtimestamp(ts).isoformat(timespec="seconds")


def collect_basic_metadata(path: Path) -> dict:
    st = path.stat()
    return {
        "size_bytes": st.st_size,
        "created": _iso(getattr(st, "st_ctime", st.st_mtime)),
        "modified": _iso(st.st_mtime),
        "accessed": _iso(st.st_atime),
    }


def get_windows_attributes(path: Path) -> tuple[bool, bool, bool]:
    """Return (is_hidden, is_system, is_readonly).

    Uses Windows file attribute bits when running on Windows; falls back
    to POSIX conventions (dotfile => hidden) elsewhere so the tool still
    behaves sensibly during development/testing on non-Windows systems.
    """
    is_hidden = is_system = is_readonly = False

    if sys.platform.startswith("win"):
        try:
            import ctypes
            FILE_ATTRIBUTE_HIDDEN = 0x2
            FILE_ATTRIBUTE_SYSTEM = 0x4
            FILE_ATTRIBUTE_READONLY = 0x1
            attrs = ctypes.windll.kernel32.GetFileAttributesW(str(path))  # type: ignore[attr-defined]
            if attrs != -1:
                is_hidden = bool(attrs & FILE_ATTRIBUTE_HIDDEN)
                is_system = bool(attrs & FILE_ATTRIBUTE_SYSTEM)
                is_readonly = bool(attrs & FILE_ATTRIBUTE_READONLY)
        except (ImportError, OSError, AttributeError):
            pass
    else:
        is_hidden = path.name.startswith(".")
        try:
            mode = path.stat().st_mode
            is_readonly = not (mode & stat.S_IWUSR)
        except OSError:
            pass

    return is_hidden, is_system, is_readonly


def guess_mime_type(path: Path) -> str | None:
    mime, _ = mimetypes.guess_type(str(path))
    return mime


def is_recently_created(created_iso: str, hours: float) -> bool:
    try:
        created = datetime.datetime.fromisoformat(created_iso)
    except ValueError:
        return False
    return (datetime.datetime.now() - created) <= datetime.timedelta(hours=hours)


def check_suspicious_location(path: Path, suspicious_locations: list[str]) -> list[str]:
    """Return which configured suspicious-location keywords appear in the path."""
    path_str = str(path)
    matches = []
    for loc in suspicious_locations:
        if loc.lower() in path_str.lower():
            matches.append(loc)
    return matches
