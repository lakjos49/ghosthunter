import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ghosthunter.detectors import entropy


def test_entropy_of_empty_bytes_is_zero():
    assert entropy.shannon_entropy(b"") == 0.0


def test_entropy_of_uniform_bytes_is_low():
    # All identical bytes -> zero entropy
    data = b"\x41" * 1000
    assert entropy.shannon_entropy(data) == 0.0


def test_entropy_of_random_bytes_is_high():
    data = os.urandom(4096)
    e = entropy.shannon_entropy(data)
    assert e > 7.0  # random data should be close to 8 bits/byte


def test_entropy_of_text_is_moderate():
    data = b"the quick brown fox jumps over the lazy dog " * 50
    e = entropy.shannon_entropy(data)
    assert 2.0 < e < 5.5


def test_file_entropy_reads_sample(tmp_path):
    f = tmp_path / "sample.bin"
    f.write_bytes(os.urandom(2048))
    e = entropy.file_entropy(f, sample_bytes=1024)
    assert e is not None
    assert 0.0 <= e <= 8.0


def test_file_entropy_missing_file_returns_none(tmp_path):
    missing = tmp_path / "does_not_exist.bin"
    assert entropy.file_entropy(missing) is None
