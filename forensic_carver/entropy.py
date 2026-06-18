from __future__ import annotations

from collections import Counter
from math import log2


LOW_ENTROPY_THRESHOLD = 2.0
VERY_HIGH_ENTROPY_THRESHOLD = 7.95


def calculate_entropy(data: bytes) -> float:
    if not data:
        return 0.0

    counts = Counter(data)
    total = len(data)
    return -sum((count / total) * log2(count / total) for count in counts.values())


def entropy_note(entropy_score: float) -> str:
    if entropy_score < LOW_ENTROPY_THRESHOLD:
        return "low entropy"
    if entropy_score > VERY_HIGH_ENTROPY_THRESHOLD:
        return "very high entropy"
    return "normal entropy"

