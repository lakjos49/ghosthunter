import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ghosthunter.detectors import extensions, filenames


def test_classify_extension_executable():
    assert extensions.classify_extension(".exe") == "Executable"
    assert extensions.classify_extension(".ps1") == "Script"
    assert extensions.classify_extension(".msi") == "Installer"
    assert extensions.classify_extension(".lnk") == "Shortcut"
    assert extensions.classify_extension(".pdf") is None


def test_extension_mismatch_true_for_jpg_that_is_zip():
    assert extensions.check_extension_mismatch(".jpg", "ZIP Archive") is True


def test_extension_mismatch_false_for_matching_type():
    assert extensions.check_extension_mismatch(".pdf", "PDF") is False


def test_extension_mismatch_false_for_docx_zip_pairing():
    # docx is legitimately a zip container; should not be flagged
    assert extensions.check_extension_mismatch(".docx", "ZIP Archive") is False


def test_extension_mismatch_false_when_no_signature():
    assert extensions.check_extension_mismatch(".jpg", None) is False


def test_double_extension_detection():
    is_double, exts, final = filenames.detect_double_extension("invoice.pdf.exe")
    assert is_double is True
    assert exts == [".pdf", ".exe"]
    assert final == ".exe"


def test_single_extension_is_not_double():
    is_double, exts, final = filenames.detect_double_extension("photo.jpg")
    assert is_double is False
    assert final == ".jpg"


def test_no_extension():
    is_double, exts, final = filenames.detect_double_extension("README")
    assert is_double is False
    assert exts == []
    assert final is None


def test_filename_indicators_double_extension_executable():
    indicators = filenames.detect_filename_indicators("invoice.pdf.exe")
    assert "Double extension" in indicators
    assert any("Executable final extension" in i for i in indicators)


def test_filename_indicators_hidden_unicode():
    name = "document\u202e.pdf.exe"
    indicators = filenames.detect_filename_indicators(name)
    assert any("Unicode" in i for i in indicators)


def test_filename_indicators_normal_file_has_none():
    indicators = filenames.detect_filename_indicators("normal_document.pdf")
    assert indicators == []


def test_filename_indicators_trailing_dot():
    indicators = filenames.detect_filename_indicators("evil.exe.")
    assert any("Trailing" in i for i in indicators)
