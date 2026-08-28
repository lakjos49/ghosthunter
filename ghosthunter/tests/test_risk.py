import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ghosthunter.analysis.risk import score_file
from ghosthunter.models import FileRecord, RiskLevel

THRESHOLDS = {"low": 0, "medium": 25, "high": 50, "critical": 75}


def test_clean_pdf_scores_zero():
    record = FileRecord(path="/x/normal.pdf", filename="normal.pdf", extension=".pdf",
                         detected_type="PDF", signature_matched=True)
    score_file(record, THRESHOLDS)
    assert record.risk_score == 0
    assert record.risk_level == RiskLevel.LOW


def test_double_extension_executable_scores_high():
    record = FileRecord(path=r"C:\Downloads\invoice.pdf.exe", filename="invoice.pdf.exe",
                         extension=".exe", double_extension=True,
                         filename_indicators=["Double extension", "Executable final extension (.exe)"],
                         location_flags=["Downloads"], recently_created=True)
    score_file(record, THRESHOLDS)
    assert record.risk_score > 25
    assert record.risk_level in (RiskLevel.MEDIUM, RiskLevel.HIGH, RiskLevel.CRITICAL)
    labels = [f.label for f in record.risk_factors]
    assert any("Double extension" in l for l in labels)


def test_extension_mismatch_adds_points():
    record = FileRecord(path="/x/holiday.jpg", filename="holiday.jpg", extension=".jpg",
                         detected_type="ZIP Archive", extension_mismatch=True)
    score_file(record, THRESHOLDS)
    assert record.risk_score >= 20
    assert any("does not match" in f.label for f in record.risk_factors)


def test_score_is_capped_at_100():
    record = FileRecord(path=r"C:\Startup\evil.pdf.exe", filename="evil.pdf.exe", extension=".exe",
                         double_extension=True,
                         filename_indicators=["Double extension", "Executable final extension (.exe)",
                                               "Unusually long filename", "Hidden or directional Unicode character"],
                         extension_mismatch=True, detected_type="PE Executable",
                         location_flags=["Startup"], is_hidden=True, recently_created=True,
                         high_entropy=True, entropy=7.99)
    score_file(record, THRESHOLDS)
    assert record.risk_score <= 100


def test_risk_level_from_score_boundaries():
    assert RiskLevel.from_score(0, THRESHOLDS) == RiskLevel.LOW
    assert RiskLevel.from_score(24, THRESHOLDS) == RiskLevel.LOW
    assert RiskLevel.from_score(25, THRESHOLDS) == RiskLevel.MEDIUM
    assert RiskLevel.from_score(49, THRESHOLDS) == RiskLevel.MEDIUM
    assert RiskLevel.from_score(50, THRESHOLDS) == RiskLevel.HIGH
    assert RiskLevel.from_score(74, THRESHOLDS) == RiskLevel.HIGH
    assert RiskLevel.from_score(75, THRESHOLDS) == RiskLevel.CRITICAL
    assert RiskLevel.from_score(100, THRESHOLDS) == RiskLevel.CRITICAL


def test_script_indicators_contribute_to_score():
    from ghosthunter.models import ScriptInfo
    record = FileRecord(path="/x/update.ps1", filename="update.ps1", extension=".ps1")
    record.script_info = ScriptInfo(indicators=["Encoded PowerShell command", "DownloadString"])
    score_file(record, THRESHOLDS)
    assert record.risk_score > 0
    assert any("script indicators" in f.label for f in record.risk_factors)
