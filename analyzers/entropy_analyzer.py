"""Streaming file and block-level Shannon entropy calculations."""

from __future__ import annotations

import math
from collections import Counter
from pathlib import Path

from core.exceptions import AnalysisError, ValidationError
from core.models.advanced_models import EntropyAnalysisResult, EntropyBlock
from core.validators import validate_file_path

_DEFAULT_MAX_BYTES = 256 * 1024 * 1024
_DEFAULT_BLOCK_SIZE = 4096


def _entropy(counts, length: int) -> float:
    if not length:
        return 0.0
    values = counts.values() if hasattr(counts, "values") else counts
    return round(-sum((count / length) * math.log2(count / length) for count in values if count), 4)


def analyze_entropy(
    file_path: str | Path,
    block_size: int = _DEFAULT_BLOCK_SIZE,
    max_bytes: int = _DEFAULT_MAX_BYTES,
) -> EntropyAnalysisResult:
    """Calculate Shannon entropy with bounded streaming reads.

    Files larger than ``max_bytes`` are scanned up to the limit and marked truncated.
    ``block_size`` is restricted to 256 bytes through 1 MiB to bound both memory and
    result-row growth.
    """
    if not 256 <= block_size <= 1024 * 1024:
        raise ValidationError("Entropy block size must be between 256 bytes and 1 MiB.")
    if max_bytes <= 0:
        raise ValidationError("Maximum bytes to scan must be positive.")
    path = validate_file_path(file_path)
    size = path.stat().st_size
    limit = min(size, max_bytes)
    total_counts: Counter[int] = Counter()
    blocks: list[EntropyBlock] = []
    processed = 0
    try:
        with path.open("rb") as file_obj:
            while processed < limit:
                data = file_obj.read(min(block_size, limit - processed))
                if not data:
                    break
                counts = Counter(data)
                total_counts.update(counts)
                blocks.append(EntropyBlock(processed, len(data), _entropy(counts, len(data))))
                processed += len(data)
    except OSError as exc:
        raise AnalysisError(f"Could not read file for entropy analysis: {exc}") from exc

    truncated = processed < size
    warnings = [f"Scan stopped at the {max_bytes:,}-byte limit."] if truncated else []
    return EntropyAnalysisResult(
        file_path=str(path), file_size=size, bytes_processed=processed,
        overall_entropy=_entropy(total_counts, processed), blocks=blocks,
        truncated=truncated, warnings=warnings,
    )
