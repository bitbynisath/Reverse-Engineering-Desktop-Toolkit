"""Models for persisted analysis sessions and generated reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True)
class AnalysisSession:
    session_id: str
    file_name: str
    file_path: str
    file_size: int
    md5: str
    sha1: str
    sha256: str
    sha512: str
    detected_file_type: str
    analyzed_at: str
    status: str
    result_json: str

    def result(self) -> dict[str, Any]:
        """Decode the compact serialized analysis result."""
        import json

        return json.loads(self.result_json)


@dataclass(frozen=True)
class GeneratedReport:
    report_id: str
    session_id: str
    format: str
    path: str
    generated_at: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
