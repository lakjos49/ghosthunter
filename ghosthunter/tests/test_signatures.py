import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ghosthunter.detectors import signatures


def test_detect_pe_signature(tmp_path):
    f = tmp_path / "fake.exe"
    f.write_bytes(b"MZ" + b"\x00" * 62 + b"junk")
    sig = signatures.detect_signature(f)
    assert sig is not None
    assert sig["type"] == "PE Executable"


def test_detect_pdf_signature(tmp_path):
    f = tmp_path / "doc.pdf"
    f.write_bytes(b"%PDF-1.4\n%rest of file")
    sig = signatures.detect_signature(f)
    assert sig["type"] == "PDF"


def test_detect_zip_signature(tmp_path):
    f = tmp_path / "arch.zip"
    f.write_bytes(b"PK\x03\x04" + b"\x00" * 20)
    sig = signatures.detect_signature(f)
    assert sig["type"] == "ZIP Archive"


def test_no_signature_for_random_bytes(tmp_path):
    f = tmp_path / "random.bin"
    f.write_bytes(b"\x11\x22\x33\x44\x55\x66")
    sig = signatures.detect_signature(f)
    assert sig is None


def test_is_extension_accepted():
    assert signatures.is_extension_accepted("PDF", ".pdf") is True
    assert signatures.is_extension_accepted("PDF", ".exe") is False
    # docx is a zip container but should be accepted for ZIP Archive type
    assert signatures.is_extension_accepted("ZIP Archive", ".docx") is True


def test_is_pe_valid_true(tmp_path):
    # Build a minimal valid-looking MZ header with e_lfanew pointing to "PE\0\0"
    header = bytearray(64)
    header[0:2] = b"MZ"
    e_lfanew = 64
    header[0x3C:0x40] = e_lfanew.to_bytes(4, "little")
    data = bytes(header) + b"PE\x00\x00" + b"\x00" * 20
    f = tmp_path / "valid.exe"
    f.write_bytes(data)
    assert signatures.is_pe_valid(f) is True


def test_is_pe_valid_false_for_fake_mz(tmp_path):
    f = tmp_path / "fake.exe"
    f.write_bytes(b"MZ" + b"\x00" * 10)
    assert signatures.is_pe_valid(f) is False
