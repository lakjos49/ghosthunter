"""Chunked file hashing so large files are never fully loaded into memory."""
from __future__ import annotations

import hashlib
from pathlib import Path

CHUNK_SIZE = 1024 * 1024  # 1 MB


def hash_file(path: Path, algorithms: tuple[str, ...] = ("sha256",)) -> dict[str, str | None]:
    """Compute one or more hashes for a file in a single streaming pass.

    Returns a dict mapping algorithm name -> hex digest (or None on error).
    """
    hashers = {alg: hashlib.new(alg) for alg in algorithms}
    try:
        with open(path, "rb") as fh:
            while True:
                chunk = fh.read(CHUNK_SIZE)
                if not chunk:
                    break
                for h in hashers.values():
                    h.update(chunk)
        return {alg: h.hexdigest() for alg, h in hashers.items()}
    except OSError:
        return {alg: None for alg in algorithms}


def sha256_file(path: Path) -> str | None:
    return hash_file(path, ("sha256",))["sha256"]
