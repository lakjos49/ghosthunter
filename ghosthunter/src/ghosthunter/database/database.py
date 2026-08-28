"""SQLite persistence layer.

Stores scan metadata, per-file metadata, and findings. File *contents*
are never stored, and nothing is ever transmitted off the local machine.
"""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from ..models import FileRecord, RiskLevel, ScanSummary

_SCHEMA_PATH = Path(__file__).parent / "schema.sql"


class Database:
    def __init__(self, db_path: str | Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.db_path))
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self._init_schema()

    def _init_schema(self) -> None:
        schema = _SCHEMA_PATH.read_text(encoding="utf-8")
        self.conn.executescript(schema)
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    # -- scans ----------------------------------------------------------------
    def create_scan(self, path: str, started_at: str) -> int:
        cur = self.conn.execute(
            "INSERT INTO scans (path, started_at) VALUES (?, ?)", (path, started_at)
        )
        self.conn.commit()
        return cur.lastrowid

    def finalize_scan(self, summary: ScanSummary) -> None:
        self.conn.execute(
            """UPDATE scans SET completed_at=?, duration_seconds=?, files_scanned=?,
               files_skipped=?, executables=?, scripts=?, archives=?, hidden_files=?,
               low_risk=?, medium_risk=?, high_risk=?, critical_risk=? WHERE scan_id=?""",
            (summary.completed_at, summary.duration_seconds, summary.files_scanned,
             summary.files_skipped, summary.executables, summary.scripts, summary.archives,
             summary.hidden_files, summary.low_risk, summary.medium_risk, summary.high_risk,
             summary.critical_risk, summary.scan_id),
        )
        self.conn.commit()

    def get_latest_scan(self) -> sqlite3.Row | None:
        return self.conn.execute(
            "SELECT * FROM scans ORDER BY scan_id DESC LIMIT 1"
        ).fetchone()

    def get_scan(self, scan_id: int) -> sqlite3.Row | None:
        return self.conn.execute("SELECT * FROM scans WHERE scan_id=?", (scan_id,)).fetchone()

    # -- files ------------------------------------------------------------------
    def save_file_record(self, scan_id: int, record: FileRecord) -> int:
        level = record.risk_level.value if isinstance(record.risk_level, RiskLevel) else record.risk_level
        cur = self.conn.execute(
            """INSERT INTO files (scan_id, path, filename, extension, size_bytes,
               created_ts, modified_ts, accessed_ts, is_hidden, is_system, is_readonly,
               sha256, md5, mime_type, detected_type, extension_mismatch, double_extension,
               entropy, risk_score, risk_level)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (scan_id, record.path, record.filename, record.extension, record.size_bytes,
             record.created, record.modified, record.accessed, int(record.is_hidden),
             int(record.is_system), int(record.is_readonly), record.sha256, record.md5,
             record.mime_type, record.detected_type, int(record.extension_mismatch),
             int(record.double_extension), record.entropy, record.risk_score, level),
        )
        file_id = cur.lastrowid

        for factor in record.risk_factors:
            self.conn.execute(
                "INSERT INTO findings (file_id, label, points, category) VALUES (?,?,?,?)",
                (file_id, factor.label, factor.points, factor.category),
            )

        if record.pe_info:
            pe = record.pe_info
            self.conn.execute(
                """INSERT INTO pe_analysis (file_id, architecture, entry_point, image_base,
                   num_sections, imported_dlls, compile_timestamp, company_name, product_name,
                   original_filename, has_version_info, max_section_entropy,
                   unusual_section_names, error) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (file_id, pe.architecture, pe.entry_point, pe.image_base, pe.num_sections,
                 json.dumps(pe.imported_dlls), pe.compile_timestamp, pe.company_name,
                 pe.product_name, pe.original_filename, int(pe.has_version_info),
                 pe.max_section_entropy, int(pe.unusual_section_names), pe.error),
            )

        if record.archive_info:
            ai = record.archive_info
            self.conn.execute(
                """INSERT INTO archive_analysis (file_id, file_count, total_uncompressed_size,
                   compression_ratio, extensions_inside, nested_archives, executables_inside,
                   scripts_inside, suspicious_names, error) VALUES (?,?,?,?,?,?,?,?,?,?)""",
                (file_id, ai.file_count, ai.total_uncompressed_size, ai.compression_ratio,
                 json.dumps(ai.extensions_inside), json.dumps(ai.nested_archives),
                 json.dumps(ai.executables_inside), json.dumps(ai.scripts_inside),
                 json.dumps(ai.suspicious_names), ai.error),
            )

        if record.script_info:
            si = record.script_info
            self.conn.execute(
                "INSERT INTO script_analysis (file_id, indicators, line_count, error) VALUES (?,?,?,?)",
                (file_id, json.dumps(si.indicators), si.line_count, si.error),
            )

        self.conn.commit()
        return file_id

    def get_findings_for_scan(self, scan_id: int, min_risk_score: int = 0) -> list[sqlite3.Row]:
        return self.conn.execute(
            """SELECT f.*, GROUP_CONCAT(fi.label, ' | ') AS reasons
               FROM files f LEFT JOIN findings fi ON fi.file_id = f.file_id
               WHERE f.scan_id=? AND f.risk_score >= ?
               GROUP BY f.file_id ORDER BY f.risk_score DESC""",
            (scan_id, min_risk_score),
        ).fetchall()

    def get_all_files_for_scan(self, scan_id: int) -> list[sqlite3.Row]:
        return self.conn.execute(
            "SELECT * FROM files WHERE scan_id=? ORDER BY risk_score DESC", (scan_id,)
        ).fetchall()
