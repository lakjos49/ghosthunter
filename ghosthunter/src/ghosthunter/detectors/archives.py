"""Safe archive metadata inspection.

Archives are inspected via their central directory / member listing only.
GhostHunter never extracts archive contents by default and enforces
strict limits to guard against zip-bomb style resource exhaustion.
"""
from __future__ import annotations

import zipfile
from pathlib import Path

from ..models import ArchiveInfo
from .extensions import SUSPICIOUS_EXTENSIONS
from .filenames import detect_filename_indicators

# Zip-bomb protection: refuse to fully enumerate absurdly large archives.
MAX_MEMBERS_TO_INSPECT = 20_000
MAX_UNCOMPRESSED_TOTAL = 20 * 1024 * 1024 * 1024  # 20 GB safety ceiling

ARCHIVE_EXTENSIONS = {".zip", ".docx", ".xlsx", ".pptx"}  # zip-based containers
NESTED_ARCHIVE_EXTENSIONS = {".zip", ".rar", ".7z", ".gz", ".tar", ".cab", ".iso"}


def analyze_zip_archive(path: Path) -> ArchiveInfo:
    """Inspect a ZIP (or ZIP-based) archive's member listing without extracting it."""
    info = ArchiveInfo()
    try:
        with zipfile.ZipFile(path, "r") as zf:
            infolist = zf.infolist()
            if len(infolist) > MAX_MEMBERS_TO_INSPECT:
                info.error = (
                    f"Archive contains {len(infolist)} entries - exceeds inspection "
                    f"limit ({MAX_MEMBERS_TO_INSPECT}); skipped for safety"
                )
                info.file_count = len(infolist)
                return info

            total_uncompressed = 0
            total_compressed = 0
            extensions: set[str] = set()

            for member in infolist:
                if member.is_dir():
                    continue
                total_uncompressed += member.file_size
                total_compressed += member.compress_size
                if total_uncompressed > MAX_UNCOMPRESSED_TOTAL:
                    info.error = "Uncompressed size exceeds safety ceiling; stopped inspection"
                    break

                name = member.filename
                ext = Path(name).suffix.lower()
                if ext:
                    extensions.add(ext)

                if ext in NESTED_ARCHIVE_EXTENSIONS:
                    info.nested_archives.append(name)
                if ext in SUSPICIOUS_EXTENSIONS:
                    category = SUSPICIOUS_EXTENSIONS[ext]
                    if category == "Executable":
                        info.executables_inside.append(name)
                    elif category == "Script":
                        info.scripts_inside.append(name)

                base_name = Path(name).name
                if detect_filename_indicators(base_name):
                    info.suspicious_names.append(name)

            info.file_count = len([m for m in infolist if not m.is_dir()])
            info.total_uncompressed_size = total_uncompressed
            info.extensions_inside = sorted(extensions)
            if total_compressed:
                info.compression_ratio = round(total_uncompressed / max(total_compressed, 1), 2)

    except zipfile.BadZipFile:
        info.error = "Not a valid ZIP archive or archive is corrupt"
    except OSError as exc:
        info.error = str(exc)

    return info


def is_zip_based(extension: str) -> bool:
    return extension.lower() in ARCHIVE_EXTENSIONS
