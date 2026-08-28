"""CSV export of findings."""
from __future__ import annotations

import csv
from pathlib import Path

from ..models import FileRecord

COLUMNS = [
    "timestamp", "filename", "path", "extension", "detected_type",
    "sha256", "risk_score", "risk_level", "reasons",
]


def write_csv_report(records: list[FileRecord], output_path: str | Path) -> Path:
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with open(output_path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=COLUMNS)
        writer.writeheader()
        for r in records:
            if r.skipped:
                continue
            writer.writerow({
                "timestamp": r.modified or r.created or "",
                "filename": r.filename,
                "path": r.path,
                "extension": r.extension,
                "detected_type": r.detected_type or "",
                "sha256": r.sha256 or "",
                "risk_score": r.risk_score,
                "risk_level": r.risk_level.value if hasattr(r.risk_level, "value") else r.risk_level,
                "reasons": " | ".join(f.label for f in r.risk_factors),
            })
    return output_path
