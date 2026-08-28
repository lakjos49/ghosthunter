"""JSON report / export generation."""
from __future__ import annotations

import json
import platform
from pathlib import Path

from .. import __version__
from ..models import FileRecord, ScanSummary


def build_json_report(summary: ScanSummary, records: list[FileRecord]) -> dict:
    return {
        "ghosthunter_version": __version__,
        "operating_system": platform.platform(),
        "scan": {
            "path": summary.path,
            "started_at": summary.started_at,
            "completed_at": summary.completed_at,
            "duration_seconds": summary.duration_seconds,
        },
        "statistics": summary.to_dict(),
        "findings": [r.to_dict() for r in records if not r.skipped and r.risk_score > 0],
        "all_files": [r.to_dict() for r in records],
    }


def write_json_report(summary: ScanSummary, records: list[FileRecord], output_path: str | Path) -> Path:
    data = build_json_report(summary, records)
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return output_path
