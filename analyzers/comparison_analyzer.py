"""Streaming byte-for-byte comparison without loading whole files into memory."""

from __future__ import annotations

from pathlib import Path

from core.exceptions import AnalysisError, ValidationError
from core.models.advanced_models import BinaryComparisonResult, DifferenceRange
from core.validators import validate_file_path


def compare_files(
    left_path: str | Path,
    right_path: str | Path,
    chunk_size: int = 64 * 1024,
    max_ranges: int = 10_000,
) -> BinaryComparisonResult:
    """Compare two files in bounded chunks and return coalesced differing offsets.

    Trailing bytes in the longer file count as differences. Only the first ``max_ranges``
    ranges are retained, while the full differing-byte count is still computed.
    """
    if not 1 <= chunk_size <= 1024 * 1024:
        raise ValidationError("Comparison chunk size must be between 1 byte and 1 MiB.")
    if max_ranges <= 0:
        raise ValidationError("Maximum difference range count must be positive.")
    left = validate_file_path(left_path)
    right = validate_file_path(right_path)
    left_size, right_size = left.stat().st_size, right.stat().st_size
    ranges: list[DifferenceRange] = []
    differing = 0
    active_start: int | None = None
    active_end = 0
    truncated = False

    def finish_range() -> None:
        nonlocal truncated, active_start
        if active_start is None:
            return
        if len(ranges) < max_ranges:
            ranges.append(DifferenceRange(active_start, active_end))
        else:
            truncated = True
        active_start = None

    try:
        with left.open("rb") as left_file, right.open("rb") as right_file:
            offset = 0
            while True:
                left_chunk = left_file.read(chunk_size)
                right_chunk = right_file.read(chunk_size)
                if not left_chunk and not right_chunk:
                    break
                overlap = min(len(left_chunk), len(right_chunk))
                for index in range(overlap):
                    position = offset + index
                    if left_chunk[index] != right_chunk[index]:
                        differing += 1
                        if active_start is None:
                            active_start = position
                        active_end = position + 1
                    else:
                        finish_range()
                if len(left_chunk) != len(right_chunk):
                    tail_start = offset + overlap
                    tail_end = offset + max(len(left_chunk), len(right_chunk))
                    differing += tail_end - tail_start
                    if active_start is None:
                        active_start = tail_start
                    active_end = tail_end
                    # Once one side reaches EOF, remaining bytes on the other side
                    # are contiguous differences; the next loop can only be EOF.
                offset += max(len(left_chunk), len(right_chunk))
            finish_range()
    except OSError as exc:
        raise AnalysisError(f"Could not compare files: {exc}") from exc

    return BinaryComparisonResult(
        left_path=str(left), right_path=str(right), left_size=left_size, right_size=right_size,
        differing_byte_count=differing, ranges=ranges, truncated_ranges=truncated,
    )
