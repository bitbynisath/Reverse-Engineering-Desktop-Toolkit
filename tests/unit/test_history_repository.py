"""Persistence and cleanup behavior for report/history storage."""

import sqlite3

from core.services.analysis_service import analyze_file
from database.repositories.sessions import SessionRepository
from reports.report_service import ReportService


def test_session_persists_searchable_metadata_without_file_bytes(tmp_path):
    source = tmp_path / "sample.bin"
    source.write_bytes(b"MZ sample payload that must not be stored")
    result = analyze_file(source)
    repository = SessionRepository(tmp_path / "history.db")
    session = repository.create_session(result)

    reopened = SessionRepository(tmp_path / "history.db")
    loaded = reopened.get_session(session.session_id)
    assert loaded is not None
    assert loaded.sha256 == result.hashes.sha256
    assert reopened.list_sessions("sample.bin")[0].session_id == session.session_id
    assert b"sample payload" not in loaded.result_json.encode()
    assert reopened.count_sessions() == 1


def test_history_delete_cascades_report_refs_and_managed_cleanup_is_bounded(tmp_path):
    source = tmp_path / "sample.bin"
    source.write_bytes(b"data")
    repository = SessionRepository(tmp_path / "history.db")
    session = repository.create_session(analyze_file(source))
    service = ReportService(repository)
    report = service.generate(session.session_id, "json")
    outside = tmp_path / "user-created.json"
    outside.write_text("keep", encoding="utf-8")
    external_record = repository.record_report(session.session_id, "json", outside)

    assert service.delete_managed_reports([report, external_record]) == 1
    assert outside.read_text(encoding="utf-8") == "keep"
    reports = repository.delete_session(session.session_id)
    assert len(reports) == 2
    assert repository.list_reports() == []
    assert repository.get_session(session.session_id) is None


def test_session_rows_store_serialized_result_only(tmp_path):
    source = tmp_path / "payload.bin"
    source.write_bytes(b"secret file contents")
    repository = SessionRepository(tmp_path / "history.db")
    repository.create_session(analyze_file(source))
    with sqlite3.connect(repository.database_path) as connection:
        result_json = connection.execute("SELECT result_json FROM analysis_sessions").fetchone()[0]
    assert "secret file contents" not in result_json
    assert "magic_preview_hex" not in result_json
    assert "magic_preview_ascii" not in result_json
