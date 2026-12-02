"""Repository for persisted static-analysis sessions and report references."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
import uuid

from app.constants import APP_ORGANIZATION
from core.models.file_models import FileAnalysisResult
from core.models.report_models import AnalysisSession, GeneratedReport
from database.connection import open_database


def get_default_database_path() -> Path:
    """Return the per-user database path without storing it in the project tree."""
    return Path.home() / f".{APP_ORGANIZATION.lower()}" / "analysis_history.db"


def _session_from_row(row: sqlite3.Row) -> AnalysisSession:
    return AnalysisSession(**{key: row[key] for key in AnalysisSession.__dataclass_fields__})


def _report_from_row(row: sqlite3.Row) -> GeneratedReport:
    return GeneratedReport(**{key: row[key] for key in GeneratedReport.__dataclass_fields__})


class SessionRepository:
    """Create, search, and delete analysis sessions in a local SQLite database."""

    def __init__(self, database_path: str | Path | None = None) -> None:
        self.database_path = Path(database_path) if database_path else get_default_database_path()

    def create_session(self, result: FileAnalysisResult, status: str = "completed") -> AnalysisSession:
        """Persist metadata, hashes, observations, and serialized results, never file bytes."""
        session_id = str(uuid.uuid4())
        signature_name = result.signature.name if result.signature else "Unknown"
        record = AnalysisSession(
            session_id=session_id,
            file_name=result.metadata.file_name,
            file_path=result.metadata.file_path,
            file_size=result.metadata.size_bytes,
            md5=result.hashes.md5,
            sha1=result.hashes.sha1,
            sha256=result.hashes.sha256,
            sha512=result.hashes.sha512,
            detected_file_type=signature_name,
            analyzed_at=result.analysis_timestamp,
            status=status,
            result_json=_serialize_result_without_content_preview(result),
        )
        with open_database(self.database_path) as connection:
            connection.execute(
                """INSERT INTO analysis_sessions (
                    session_id, file_name, file_path, file_size, md5, sha1, sha256,
                    sha512, detected_file_type, analyzed_at, status, result_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    record.session_id, record.file_name, record.file_path, record.file_size,
                    record.md5, record.sha1, record.sha256, record.sha512,
                    record.detected_file_type, record.analyzed_at, record.status,
                    record.result_json,
                ),
            )
        return record

    def get_session(self, session_id: str) -> AnalysisSession | None:
        with open_database(self.database_path) as connection:
            row = connection.execute(
                "SELECT * FROM analysis_sessions WHERE session_id = ?", (session_id,)
            ).fetchone()
        return _session_from_row(row) if row else None

    def list_sessions(self, query: str = "", limit: int = 500) -> list[AnalysisSession]:
        """Search file name, path, hashes, detected type, status, and timestamp."""
        if not 1 <= limit <= 5000:
            raise ValueError("History limit must be between 1 and 5,000.")
        with open_database(self.database_path) as connection:
            if query.strip():
                term = f"%{query.strip()}%"
                rows = connection.execute(
                    """SELECT * FROM analysis_sessions
                       WHERE file_name LIKE ? OR file_path LIKE ? OR md5 LIKE ? OR sha1 LIKE ?
                         OR sha256 LIKE ? OR sha512 LIKE ? OR detected_file_type LIKE ?
                         OR analyzed_at LIKE ? OR status LIKE ?
                       ORDER BY analyzed_at DESC, rowid DESC LIMIT ?""",
                    (term,) * 9 + (limit,),
                ).fetchall()
            else:
                rows = connection.execute(
                    "SELECT * FROM analysis_sessions ORDER BY analyzed_at DESC, rowid DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [_session_from_row(row) for row in rows]

    def count_sessions(self) -> int:
        with open_database(self.database_path) as connection:
            row = connection.execute("SELECT COUNT(*) FROM analysis_sessions").fetchone()
        return int(row[0])

    def record_report(self, session_id: str, report_format: str, path: str | Path) -> GeneratedReport:
        """Record an application-generated report associated with an existing session."""
        report = GeneratedReport(
            report_id=str(uuid.uuid4()),
            session_id=session_id,
            format=report_format.lower(),
            path=str(Path(path).resolve()),
            generated_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        )
        with open_database(self.database_path) as connection:
            connection.execute(
                "INSERT INTO generated_reports (report_id, session_id, format, path, generated_at) VALUES (?, ?, ?, ?, ?)",
                (report.report_id, report.session_id, report.format, report.path, report.generated_at),
            )
        return report

    def list_reports(self, session_id: str | None = None) -> list[GeneratedReport]:
        with open_database(self.database_path) as connection:
            if session_id:
                rows = connection.execute(
                    "SELECT * FROM generated_reports WHERE session_id = ? ORDER BY generated_at DESC",
                    (session_id,),
                ).fetchall()
            else:
                rows = connection.execute(
                    "SELECT * FROM generated_reports ORDER BY generated_at DESC"
                ).fetchall()
        return [_report_from_row(row) for row in rows]

    def delete_session(self, session_id: str) -> list[GeneratedReport]:
        """Delete one history record and return report references for managed cleanup."""
        with open_database(self.database_path) as connection:
            rows = connection.execute(
                "SELECT * FROM generated_reports WHERE session_id = ?", (session_id,)
            ).fetchall()
            connection.execute("DELETE FROM analysis_sessions WHERE session_id = ?", (session_id,))
        return [_report_from_row(row) for row in rows]

    def delete_all_sessions(self) -> list[GeneratedReport]:
        """Delete history rows only; caller decides which app-managed reports to remove."""
        with open_database(self.database_path) as connection:
            rows = connection.execute("SELECT * FROM generated_reports").fetchall()
            connection.execute("DELETE FROM analysis_sessions")
        return [_report_from_row(row) for row in rows]


def _serialize_result_without_content_preview(result: FileAnalysisResult) -> str:
    """Keep analysis metadata while excluding byte previews that may contain user data."""
    data = result.to_dict()
    data.pop("magic_preview_hex", None)
    data.pop("magic_preview_ascii", None)
    return json.dumps(data, ensure_ascii=False, separators=(",", ":"))
