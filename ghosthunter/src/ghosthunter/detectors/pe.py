"""Static PE (Portable Executable) metadata analysis.

Uses `pefile` to parse the binary structure of EXE/DLL/SYS files. The
file is only parsed as data - it is never loaded as a native module or
executed.
"""
from __future__ import annotations

from pathlib import Path

from ..detectors.entropy import shannon_entropy
from ..models import PEInfo

try:
    import pefile
    PEFILE_AVAILABLE = True
except ImportError:  # pragma: no cover - exercised when pefile isn't installed
    PEFILE_AVAILABLE = False

# Section names that legitimate compilers rarely produce; seeing them can
# indicate packing or manual section renaming. This is a weak heuristic.
_UNUSUAL_SECTION_NAMES = {".packed", ".upx0", ".upx1", ".upx2", ".aspack", ".vmp0", ".vmp1", ".themida"}


def analyze_pe(path: Path) -> PEInfo:
    info = PEInfo()
    if not PEFILE_AVAILABLE:
        info.error = "pefile not installed; PE analysis skipped"
        return info

    try:
        pe = pefile.PE(str(path), fast_load=True)
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"],
        ])
    except Exception as exc:  # noqa: BLE001 - pefile raises many exception types
        info.error = f"Could not parse PE structure: {exc}"
        return info

    try:
        info.architecture = _describe_machine(pe.FILE_HEADER.Machine)
        info.entry_point = hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
        info.image_base = hex(pe.OPTIONAL_HEADER.ImageBase)
        info.num_sections = pe.FILE_HEADER.NumberOfSections
        info.compile_timestamp = _format_timestamp(pe.FILE_HEADER.TimeDateStamp)

        sections = []
        max_entropy = 0.0
        unusual_section_found = False
        for section in pe.sections:
            name = section.Name.rstrip(b"\x00").decode(errors="replace")
            try:
                data = section.get_data()
                sec_entropy = round(shannon_entropy(data), 2) if data else 0.0
            except Exception:  # noqa: BLE001
                sec_entropy = 0.0
            max_entropy = max(max_entropy, sec_entropy)
            if name.lower() in _UNUSUAL_SECTION_NAMES:
                unusual_section_found = True
            sections.append({
                "name": name,
                "virtual_size": section.Misc_VirtualSize,
                "raw_size": section.SizeOfRawData,
                "entropy": sec_entropy,
            })
        info.sections = sections
        info.max_section_entropy = round(max_entropy, 2)
        info.unusual_section_names = unusual_section_found

        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            dlls = []
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                try:
                    dlls.append(entry.dll.decode(errors="replace"))
                except Exception:  # noqa: BLE001
                    continue
            info.imported_dlls = dlls

        _extract_version_info(pe, info)
    except Exception as exc:  # noqa: BLE001
        info.error = f"Partial PE parse error: {exc}"
    finally:
        try:
            pe.close()
        except Exception:  # noqa: BLE001
            pass

    return info


def _describe_machine(machine_value: int) -> str:
    mapping = {
        0x014c: "x86 (32-bit)",
        0x8664: "x64 (64-bit)",
        0x01c4: "ARM",
        0xaa64: "ARM64",
    }
    return mapping.get(machine_value, f"Unknown (0x{machine_value:04x})")


def _format_timestamp(ts: int) -> str:
    import datetime
    try:
        return datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        return f"invalid ({ts})"


def _extract_version_info(pe, info: PEInfo) -> None:
    if not hasattr(pe, "FileInfo"):
        return
    for file_info_list in pe.FileInfo:
        for entry in file_info_list:
            if hasattr(entry, "StringTable"):
                info.has_version_info = True
                for st in entry.StringTable:
                    for key, value in st.entries.items():
                        k = key.decode(errors="replace") if isinstance(key, bytes) else key
                        v = value.decode(errors="replace") if isinstance(value, bytes) else value
                        if k == "CompanyName":
                            info.company_name = v or None
                        elif k == "ProductName":
                            info.product_name = v or None
                        elif k == "OriginalFilename":
                            info.original_filename = v or None
