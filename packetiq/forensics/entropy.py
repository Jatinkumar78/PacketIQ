"""Shannon entropy of a byte string — the file-forensics packing/encryption signal."""

from __future__ import annotations

import math
from collections import Counter


def shannon_entropy(data: bytes) -> float:
    """Entropy of ``data`` in bits per byte (0.0–8.0); 0.0 for empty input.

    A value near 8.0 means the bytes are close to random — compressed, encrypted or
    packed — while structured content (text, uncompressed formats, code with lots of
    zero padding) sits well below. This is a measurement of the bytes handed in, not
    an inference: the interpretation (e.g. "likely packed") is made elsewhere and only
    where the file type does not already explain a high value.
    """
    if not data:
        return 0.0
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in Counter(data).values())
