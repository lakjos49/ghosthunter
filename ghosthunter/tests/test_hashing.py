import hashlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ghosthunter.utils.hashing import hash_file, sha256_file


def test_sha256_matches_hashlib(tmp_path):
    f = tmp_path / "data.bin"
    content = b"The quick brown fox jumps over the lazy dog" * 1000
    f.write_bytes(content)

    expected = hashlib.sha256(content).hexdigest()
    assert sha256_file(f) == expected


def test_hash_file_multiple_algorithms(tmp_path):
    f = tmp_path / "data.bin"
    content = b"hello world" * 500
    f.write_bytes(content)

    digests = hash_file(f, ("sha256", "md5"))
    assert digests["sha256"] == hashlib.sha256(content).hexdigest()
    assert digests["md5"] == hashlib.md5(content).hexdigest()


def test_hash_file_streams_large_file(tmp_path):
    # Ensure chunked reading produces the same digest as reading it whole,
    # for a file larger than the chunk size.
    f = tmp_path / "large.bin"
    content = bytes(range(256)) * 20000  # ~5MB, several chunks
    f.write_bytes(content)

    expected = hashlib.sha256(content).hexdigest()
    assert sha256_file(f) == expected


def test_hash_missing_file_returns_none(tmp_path):
    missing = tmp_path / "nope.bin"
    digests = hash_file(missing, ("sha256",))
    assert digests["sha256"] is None
