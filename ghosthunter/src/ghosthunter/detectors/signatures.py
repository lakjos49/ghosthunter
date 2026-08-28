"""Magic-byte / file-signature database and detector.

New signatures can be added by appending to FILE_SIGNATURES. Detection
never relies solely on the file extension.
"""
from __future__ import annotations

from pathlib import Path
from typing import Optional


# Each entry: type name, category, associated "normal" extensions,
# and one or more possible magic byte prefixes (offset defaults to 0).
FILE_SIGNATURES: list[dict] = [
    # --- Windows executables -------------------------------------------------
    {"type": "PE Executable", "category": "executable",
     "extensions": [".exe", ".dll", ".sys", ".scr", ".cpl", ".ocx", ".drv"],
     "magics": [b"MZ"]},

    # --- Documents -------------------------------------------------------------
    {"type": "PDF", "category": "document", "extensions": [".pdf"],
     "magics": [b"%PDF"]},
    {"type": "MS Office (legacy OLE)", "category": "document",
     "extensions": [".doc", ".xls", ".ppt", ".msi", ".msp"],
     "magics": [b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"]},

    # --- Images ------------------------------------------------------------
    {"type": "JPEG", "category": "image", "extensions": [".jpg", ".jpeg"],
     "magics": [b"\xff\xd8\xff"]},
    {"type": "PNG", "category": "image", "extensions": [".png"],
     "magics": [b"\x89PNG\r\n\x1a\n"]},
    {"type": "GIF", "category": "image", "extensions": [".gif"],
     "magics": [b"GIF87a", b"GIF89a"]},
    {"type": "BMP", "category": "image", "extensions": [".bmp"],
     "magics": [b"BM"]},
    {"type": "WEBP", "category": "image", "extensions": [".webp"],
     "magics": [b"RIFF"]},  # further validated by "WEBP" at offset 8
    {"type": "ICO", "category": "image", "extensions": [".ico"],
     "magics": [b"\x00\x00\x01\x00"]},

    # --- Archives ------------------------------------------------------------
    {"type": "ZIP Archive", "category": "archive", "extensions": [".zip"],
     "magics": [b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"]},
    {"type": "RAR Archive", "category": "archive", "extensions": [".rar"],
     "magics": [b"Rar!\x1a\x07\x00", b"Rar!\x1a\x07\x01\x00"]},
    {"type": "7-Zip Archive", "category": "archive", "extensions": [".7z"],
     "magics": [b"7z\xbc\xaf\x27\x1c"]},
    {"type": "GZIP Archive", "category": "archive", "extensions": [".gz", ".gzip"],
     "magics": [b"\x1f\x8b"]},

    # --- Other -----------------------------------------------------------------
    {"type": "Windows Shortcut (LNK)", "category": "shortcut", "extensions": [".lnk"],
     "magics": [b"\x4c\x00\x00\x00\x01\x14\x02\x00"]},
    {"type": "Windows Cabinet", "category": "archive", "extensions": [".cab"],
     "magics": [b"MSCF"]},
    {"type": "MSI Installer", "category": "installer", "extensions": [".msi"],
     "magics": [b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"]},
    {"type": "ISO 9660 Image", "category": "disk_image", "extensions": [".iso"],
     "magics": [b"CD001"]},  # offset 0x8001 in practice; treated as heuristic
    {"type": "SQLite Database", "category": "database", "extensions": [".db", ".sqlite", ".sqlite3"],
     "magics": [b"SQLite format 3\x00"]},
    {"type": "WAV Audio", "category": "media", "extensions": [".wav"],
     "magics": [b"RIFF"]},
    {"type": "MP3 Audio", "category": "media", "extensions": [".mp3"],
     "magics": [b"ID3", b"\xff\xfb", b"\xff\xf3", b"\xff\xf2"]},
    {"type": "MP4 Video", "category": "media", "extensions": [".mp4", ".m4a", ".mov"],
     "magics": [b"\x00\x00\x00\x18ftyp", b"\x00\x00\x00\x20ftyp", b"ftyp"]},
]

# Maps a detected type -> set of extensions considered a "normal" pairing.
# Used by the extension-mismatch detector so legitimate multi-extension
# formats (e.g. docx is also a zip) are not flagged aggressively.
_ACCEPTED_PAIRINGS: dict[str, set[str]] = {
    sig["type"]: {e.lower() for e in sig["extensions"]} for sig in FILE_SIGNATURES
}
# Office Open XML files are technically ZIPs; treat their extensions as
# acceptable for both signature families.
_ACCEPTED_PAIRINGS["ZIP Archive"] |= {".docx", ".xlsx", ".pptx", ".zip"}


def read_header(path: Path, length: int = 32) -> bytes:
    try:
        with open(path, "rb") as fh:
            return fh.read(length)
    except OSError:
        return b""


def detect_signature(path: Path) -> Optional[dict]:
    """Return the matching signature dict, or None if no signature matched."""
    header = read_header(path, 64)
    if not header:
        return None

    for sig in FILE_SIGNATURES:
        for magic in sig["magics"]:
            if header.startswith(magic):
                # Extra validation for RIFF-based containers to disambiguate
                # WAV vs WEBP, both of which start with "RIFF".
                if magic == b"RIFF":
                    subtype = header[8:12]
                    if sig["type"] == "WEBP" and subtype != b"WEBP":
                        continue
                    if sig["type"] == "WAV Audio" and subtype != b"WAVE":
                        continue
                return sig
    return None


def is_extension_accepted(detected_type: str, extension: str) -> bool:
    """Whether `extension` is a normal/legitimate extension for detected_type."""
    accepted = _ACCEPTED_PAIRINGS.get(detected_type)
    if accepted is None:
        return True  # unknown detected type: don't flag
    return extension.lower() in accepted


def is_pe_valid(path: Path) -> bool:
    """Cheap sanity check that a file claiming MZ has a plausible PE header."""
    try:
        with open(path, "rb") as fh:
            data = fh.read(0x40)
            if len(data) < 0x40 or data[:2] != b"MZ":
                return False
            e_lfanew = int.from_bytes(data[0x3C:0x40], "little")
            fh.seek(e_lfanew)
            pe_sig = fh.read(4)
            return pe_sig == b"PE\x00\x00"
    except OSError:
        return False
