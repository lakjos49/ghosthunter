"""Shannon entropy calculation for heuristic packed/encrypted detection.

High entropy is only a heuristic. Archives, media, and legitimately
encrypted files also produce high entropy values, so this must never be
treated as proof of malicious intent.
"""
from __future__ import annotations

import math
from collections import Counter
from pathlib import Path


def shannon_entropy(data: bytes) -> float:
    """Return the Shannon entropy (bits per byte, 0.0-8.0) of `data`."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def file_entropy(path: Path, sample_bytes: int = 1_048_576) -> float | None:
    """Compute entropy on a bounded sample of the file rather than the whole thing.

    For files smaller than `sample_bytes` the entire file is read. For
    larger files a sample is taken from the start of the file, which is
    sufficient for the heuristic while keeping performance predictable.
    """
    try:
        with open(path, "rb") as fh:
            data = fh.read(sample_bytes)
    except OSError:
        return None
    if not data:
        return 0.0
    return round(shannon_entropy(data), 2)
