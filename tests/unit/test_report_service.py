"""Report output format validation and untrusted metadata handling."""

import csv
import html
import json

from core.services.analysis_service import analyze_file
from database.repositories.sessions import SessionRepository
from reports.report_service import ReportService


def _session(tmp_path):
    source = tmp_path / "sample.bin"
    source.write_bytes(b"MZ sample")
    result = analyze_file(source)
    result.metadata.file_name = "<script>alert(1)</script>.bin"
    result.metadata.file_path = "=HYPERLINK(\"https://example.invalid\")"
    repository = SessionRepository(tmp_path / "history.db")
    session = repository.create_session(result)
    return repository, session


def test_json_csv_html_reports_are_readable_and_safe(tmp_path):
    repository, session = _session(tmp_path)
    service = ReportService(repository)

    json_report = service.generate(session.session_id, "json")
    payload = json.loads(open(json_report.path, encoding="utf-8").read())
    assert payload["analysis"]["metadata"]["file_name"].startswith("<script>")
    assert "magic_preview_hex" not in payload["analysis"]

    csv_report = service.generate(session.session_id, "csv")
    with open(csv_report.path, encoding="utf-8-sig", newline="") as handle:
        row = next(csv.DictReader(handle))
    assert row["file_path"].startswith("'=")

    html_report = service.generate(session.session_id, "html")
    document = open(html_report.path, encoding="utf-8").read()
    assert "<script>alert(1)</script>" not in document
    assert html.escape("<script>alert(1)</script>") in document
    assert "heuristic observations" in document


def test_pdf_report_or_clear_optional_dependency_error(tmp_path):
    import pytest

    from core.exceptions import ConfigurationError

    repository, session = _session(tmp_path)
    service = ReportService(repository)
    try:
        report = service.generate(session.session_id, "pdf")
    except ConfigurationError as exc:
        assert "ReportLab" in str(exc)
    else:
        assert open(report.path, "rb").read(5) == b"%PDF-"


def test_unsupported_report_format_is_rejected(tmp_path):
    import pytest

    from core.exceptions import ValidationError

    repository, session = _session(tmp_path)
    with pytest.raises(ValidationError):
        ReportService(repository).generate(session.session_id, "exe")
