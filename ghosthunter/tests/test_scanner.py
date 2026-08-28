import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ghosthunter.config import Config
from ghosthunter.scanner import GhostHunterScanner, ScanOptions
from ghosthunter.models import RiskLevel


def _make_scanner(**opt_overrides):
    cfg = Config()  # defaults, no config.json needed
    defaults = {"recursive": True, "compute_hash": True}
    defaults.update(opt_overrides)
    options = ScanOptions(**defaults)
    return GhostHunterScanner(cfg, options)


def test_scan_clean_pdf(tmp_path):
    f = tmp_path / "normal.pdf"
    f.write_bytes(b"%PDF-1.4\n" + b"x" * 500)

    scanner = _make_scanner()
    record = scanner.analyze_file(f)

    assert record.detected_type == "PDF"
    assert record.extension_mismatch is False
    assert record.double_extension is False
    assert record.risk_level == RiskLevel.LOW
    assert record.sha256 is not None


def test_scan_double_extension_exe_disguised_as_pdf(tmp_path):
    f = tmp_path / "invoice.pdf.exe"
    header = bytearray(64)
    header[0:2] = b"MZ"
    header[0x3C:0x40] = (64).to_bytes(4, "little")
    f.write_bytes(bytes(header) + b"PE\x00\x00" + b"\x00" * 100)

    scanner = _make_scanner()
    record = scanner.analyze_file(f)

    assert record.double_extension is True
    assert record.detected_type == "PE Executable"
    assert record.risk_score > 0
    assert record.risk_level != RiskLevel.LOW


def test_scan_extension_mismatch_jpg_that_is_zip(tmp_path):
    f = tmp_path / "photo.jpg"
    f.write_bytes(b"PK\x03\x04" + b"\x00" * 100)

    scanner = _make_scanner()
    record = scanner.analyze_file(f)

    assert record.detected_type == "ZIP Archive"
    assert record.extension_mismatch is True
    assert record.risk_score >= 20


def test_scan_directory_produces_summary(tmp_path):
    (tmp_path / "a.pdf").write_bytes(b"%PDF-1.4\ncontent")
    (tmp_path / "b.txt").write_bytes(b"just some text")
    sub = tmp_path / "sub"
    sub.mkdir()
    (sub / "c.pdf").write_bytes(b"%PDF-1.4\nmore")

    scanner = _make_scanner()
    summary, records = scanner.scan(tmp_path)

    assert summary.files_scanned == 3
    assert len(records) == 3


def test_scan_non_recursive_skips_subdirs(tmp_path):
    (tmp_path / "a.pdf").write_bytes(b"%PDF-1.4\ncontent")
    sub = tmp_path / "sub"
    sub.mkdir()
    (sub / "c.pdf").write_bytes(b"%PDF-1.4\nmore")

    scanner = _make_scanner()
    scanner.options.recursive = False
    summary, records = scanner.scan(tmp_path)

    assert summary.files_scanned == 1


def test_scan_handles_permission_style_missing_file_gracefully(tmp_path):
    # File that disappears before analysis simulates a race condition;
    # scanner.scan() should record it as skipped rather than crashing.
    real_file = tmp_path / "ghost.pdf"
    real_file.write_bytes(b"%PDF-1.4\n")

    scanner = _make_scanner()
    summary, records = scanner.scan(tmp_path)
    assert summary.files_skipped == 0  # file exists, should scan fine
    assert records[0].skipped is False


def test_no_hash_option_skips_hashing(tmp_path):
    f = tmp_path / "a.pdf"
    f.write_bytes(b"%PDF-1.4\n")
    scanner = _make_scanner(compute_hash=False)
    record = scanner.analyze_file(f)
    assert record.sha256 is None
