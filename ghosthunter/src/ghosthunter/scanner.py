"""Core directory/file scanning orchestration.

Ties together metadata collection, signature detection, extension
analysis, filename heuristics, entropy, PE analysis, script analysis,
archive analysis, and risk scoring. Read-only throughout: files are
opened for reading only, never executed, modified, or deleted.
"""
from __future__ import annotations

import datetime
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterator, Optional

from .analysis import metadata as meta
from .analysis.risk import score_file
from .config import Config
from .detectors import archives, entropy, extensions, filenames, pe as pe_detector, scripts, signatures
from .models import FileRecord, RiskLevel, ScanSummary
from .utils.hashing import hash_file


@dataclass
class ScanOptions:
    recursive: bool = True
    compute_hash: bool = True
    compute_md5: bool = False
    max_size_mb: Optional[float] = None
    recent_hours: Optional[float] = None


class GhostHunterScanner:
    def __init__(self, config: Config, options: ScanOptions):
        self.config = config
        self.options = options
        self.thresholds = config.get("risk_thresholds")
        self.ignored_dirs = set(config.get("ignored_directories", []))
        self.suspicious_locations = config.get("suspicious_locations", [])
        self.entropy_sample = config.get("entropy_sample_bytes", 1_048_576)
        self.entropy_threshold = config.get("entropy_high_threshold", 7.5)
        self.max_size_bytes = (
            (options.max_size_mb or config.get("max_file_size_mb", 500)) * 1024 * 1024
        )

    # -- directory walking ------------------------------------------------------
    def iter_files(self, root: Path) -> Iterator[Path]:
        if root.is_file():
            yield root
            return
        if self.options.recursive:
            for dirpath, dirnames, filenames_ in os.walk(root):
                dirnames[:] = [d for d in dirnames if d not in self.ignored_dirs]
                for fname in filenames_:
                    yield Path(dirpath) / fname
        else:
            for entry in root.iterdir():
                if entry.is_file():
                    yield entry

    # -- single-file analysis ---------------------------------------------------
    def analyze_file(self, path: Path) -> FileRecord:
        record = FileRecord(path=str(path), filename=path.name, extension=path.suffix.lower())

        try:
            basic = meta.collect_basic_metadata(path)
        except OSError as exc:
            record.skipped = True
            record.skip_reason = str(exc)
            return record

        record.size_bytes = basic["size_bytes"]
        record.created = basic["created"]
        record.modified = basic["modified"]
        record.accessed = basic["accessed"]

        if record.size_bytes > self.max_size_bytes:
            record.skipped = True
            record.skip_reason = f"File exceeds max-size limit ({self.max_size_bytes // (1024*1024)} MB)"
            return record

        record.is_hidden, record.is_system, record.is_readonly = meta.get_windows_attributes(path)
        record.mime_type = meta.guess_mime_type(path)

        # -- hashing --------------------------------------------------------
        if self.options.compute_hash:
            algos = ("sha256", "md5") if self.options.compute_md5 else ("sha256",)
            digests = hash_file(path, algos)
            record.sha256 = digests.get("sha256")
            record.md5 = digests.get("md5")

        # -- signature detection ---------------------------------------------
        sig = signatures.detect_signature(path)
        if sig:
            record.detected_type = sig["type"]
            record.signature_matched = True
            if sig["type"] == "PE Executable" and not signatures.is_pe_valid(path):
                record.filename_indicators.append("Claims PE signature but header is malformed")

        record.extension_mismatch = extensions.check_extension_mismatch(
            record.extension, record.detected_type)

        # -- filename heuristics -----------------------------------------------
        is_double, all_exts, final_ext = filenames.detect_double_extension(record.filename)
        record.double_extension = is_double
        record.declared_extensions = all_exts
        record.filename_indicators.extend(filenames.detect_filename_indicators(record.filename))

        # -- location ------------------------------------------------------------
        record.location_flags = meta.check_suspicious_location(path, self.suspicious_locations)

        # -- recency ---------------------------------------------------------------
        recent_window = self.options.recent_hours if self.options.recent_hours is not None else 24
        record.recently_created = meta.is_recently_created(record.created, recent_window)

        # -- entropy ----------------------------------------------------------------
        ent = entropy.file_entropy(path, self.entropy_sample)
        record.entropy = ent
        if ent is not None and ent >= self.entropy_threshold:
            record.high_entropy = True

        # -- type-specific deep analysis ---------------------------------------------
        category = extensions.classify_extension(record.extension)
        if record.detected_type == "PE Executable" or record.extension in (".exe", ".dll", ".sys", ".scr"):
            record.pe_info = pe_detector.analyze_pe(path)
        elif record.extension in scripts.SCRIPT_EXTENSIONS:
            record.script_info = scripts.analyze_script(path)
        elif archives.is_zip_based(record.extension) or record.detected_type == "ZIP Archive":
            record.archive_info = archives.analyze_zip_archive(path)

        score_file(record, self.thresholds)
        return record

    # -- full scan ---------------------------------------------------------------
    def scan(
        self,
        root: str | Path,
        progress_cb: Optional[Callable[[Path, FileRecord], None]] = None,
    ) -> tuple[ScanSummary, list[FileRecord]]:
        root = Path(root).resolve()
        started = datetime.datetime.now()
        summary = ScanSummary(path=str(root), started_at=started.isoformat(timespec="seconds"))
        records: list[FileRecord] = []

        for file_path in self.iter_files(root):
            try:
                record = self.analyze_file(file_path)
            except PermissionError:
                record = FileRecord(path=str(file_path), filename=file_path.name,
                                     extension=file_path.suffix.lower(),
                                     skipped=True, skip_reason="Permission denied")
            except FileNotFoundError:
                record = FileRecord(path=str(file_path), filename=file_path.name,
                                     extension=file_path.suffix.lower(),
                                     skipped=True, skip_reason="File disappeared during scan")
            except OSError as exc:
                record = FileRecord(path=str(file_path), filename=file_path.name,
                                     extension=file_path.suffix.lower(),
                                     skipped=True, skip_reason=f"OS error: {exc}")
            except Exception as exc:  # noqa: BLE001 - scanner must never crash the run
                record = FileRecord(path=str(file_path), filename=file_path.name,
                                     extension=file_path.suffix.lower(),
                                     skipped=True, skip_reason=f"Unexpected error: {exc}")

            records.append(record)
            self._update_summary(summary, record)
            if progress_cb:
                progress_cb(file_path, record)

        completed = datetime.datetime.now()
        summary.completed_at = completed.isoformat(timespec="seconds")
        summary.duration_seconds = round((completed - started).total_seconds(), 3)
        return summary, records

    @staticmethod
    def _update_summary(summary: ScanSummary, record: FileRecord) -> None:
        if record.skipped:
            summary.files_skipped += 1
            return
        summary.files_scanned += 1

        category = extensions.classify_extension(record.extension)
        if category == "Executable" or record.detected_type == "PE Executable":
            summary.executables += 1
        elif category == "Script":
            summary.scripts += 1
        if archives.is_zip_based(record.extension) or record.detected_type == "ZIP Archive":
            summary.archives += 1
        if record.is_hidden:
            summary.hidden_files += 1

        level = record.risk_level
        if level == RiskLevel.LOW:
            summary.low_risk += 1
        elif level == RiskLevel.MEDIUM:
            summary.medium_risk += 1
        elif level == RiskLevel.HIGH:
            summary.high_risk += 1
        elif level == RiskLevel.CRITICAL:
            summary.critical_risk += 1
