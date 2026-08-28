"""Data models shared across GhostHunter modules."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Optional


class RiskLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @staticmethod
    def from_score(score: int, thresholds: dict[str, int]) -> "RiskLevel":
        if score >= thresholds.get("critical", 75):
            return RiskLevel.CRITICAL
        if score >= thresholds.get("high", 50):
            return RiskLevel.HIGH
        if score >= thresholds.get("medium", 25):
            return RiskLevel.MEDIUM
        return RiskLevel.LOW


@dataclass
class RiskFactor:
    """A single contributing reason to a file's risk score."""
    label: str
    points: int
    category: str = "general"


@dataclass
class PEInfo:
    architecture: Optional[str] = None
    entry_point: Optional[str] = None
    image_base: Optional[str] = None
    num_sections: Optional[int] = None
    sections: list[dict[str, Any]] = field(default_factory=list)
    imported_dlls: list[str] = field(default_factory=list)
    compile_timestamp: Optional[str] = None
    company_name: Optional[str] = None
    product_name: Optional[str] = None
    original_filename: Optional[str] = None
    has_version_info: bool = False
    max_section_entropy: Optional[float] = None
    unusual_section_names: bool = False
    error: Optional[str] = None


@dataclass
class ScriptInfo:
    indicators: list[str] = field(default_factory=list)
    line_count: int = 0
    error: Optional[str] = None


@dataclass
class ArchiveInfo:
    file_count: int = 0
    total_uncompressed_size: int = 0
    compression_ratio: Optional[float] = None
    extensions_inside: list[str] = field(default_factory=list)
    nested_archives: list[str] = field(default_factory=list)
    executables_inside: list[str] = field(default_factory=list)
    scripts_inside: list[str] = field(default_factory=list)
    suspicious_names: list[str] = field(default_factory=list)
    error: Optional[str] = None


@dataclass
class FileRecord:
    """Full analysis result for a single scanned file."""

    path: str
    filename: str
    extension: str
    size_bytes: int = 0
    created: Optional[str] = None
    modified: Optional[str] = None
    accessed: Optional[str] = None
    is_hidden: bool = False
    is_system: bool = False
    is_readonly: bool = False

    sha256: Optional[str] = None
    md5: Optional[str] = None
    mime_type: Optional[str] = None

    declared_extensions: list[str] = field(default_factory=list)
    detected_type: Optional[str] = None
    signature_matched: bool = False
    extension_mismatch: bool = False
    double_extension: bool = False

    entropy: Optional[float] = None
    high_entropy: bool = False

    filename_indicators: list[str] = field(default_factory=list)
    location_flags: list[str] = field(default_factory=list)
    recently_created: bool = False

    pe_info: Optional[PEInfo] = None
    script_info: Optional[ScriptInfo] = None
    archive_info: Optional[ArchiveInfo] = None

    risk_score: int = 0
    risk_level: RiskLevel = RiskLevel.LOW
    risk_factors: list[RiskFactor] = field(default_factory=list)

    skipped: bool = False
    skip_reason: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        d = {
            "path": self.path,
            "filename": self.filename,
            "extension": self.extension,
            "size_bytes": self.size_bytes,
            "created": self.created,
            "modified": self.modified,
            "accessed": self.accessed,
            "is_hidden": self.is_hidden,
            "is_system": self.is_system,
            "is_readonly": self.is_readonly,
            "sha256": self.sha256,
            "md5": self.md5,
            "mime_type": self.mime_type,
            "declared_extensions": self.declared_extensions,
            "detected_type": self.detected_type,
            "signature_matched": self.signature_matched,
            "extension_mismatch": self.extension_mismatch,
            "double_extension": self.double_extension,
            "entropy": self.entropy,
            "high_entropy": self.high_entropy,
            "filename_indicators": self.filename_indicators,
            "location_flags": self.location_flags,
            "recently_created": self.recently_created,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level.value if isinstance(self.risk_level, RiskLevel) else self.risk_level,
            "risk_factors": [{"label": r.label, "points": r.points, "category": r.category} for r in self.risk_factors],
            "skipped": self.skipped,
            "skip_reason": self.skip_reason,
        }
        if self.pe_info:
            d["pe_info"] = self.pe_info.__dict__
        if self.script_info:
            d["script_info"] = self.script_info.__dict__
        if self.archive_info:
            d["archive_info"] = self.archive_info.__dict__
        return d


@dataclass
class ScanSummary:
    scan_id: Optional[int] = None
    path: str = ""
    started_at: str = ""
    completed_at: str = ""
    duration_seconds: float = 0.0
    files_scanned: int = 0
    files_skipped: int = 0
    executables: int = 0
    scripts: int = 0
    archives: int = 0
    hidden_files: int = 0
    low_risk: int = 0
    medium_risk: int = 0
    high_risk: int = 0
    critical_risk: int = 0

    @property
    def suspicious_findings(self) -> int:
        return self.medium_risk + self.high_risk + self.critical_risk

    def to_dict(self) -> dict[str, Any]:
        d = self.__dict__.copy()
        d["suspicious_findings"] = self.suspicious_findings
        return d
