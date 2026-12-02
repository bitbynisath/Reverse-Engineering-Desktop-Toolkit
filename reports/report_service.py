"""JSON, CSV, HTML, and optional PDF reports for persisted analysis sessions."""

from __future__ import annotations

import csv
from datetime import datetime, timezone
import html
import json
import logging
from pathlib import Path
import re
import tempfile
from typing import Any
from xml.sax.saxutils import escape as xml_escape

from core.exceptions import AnalysisError, ConfigurationError, FileAccessError, ValidationError
from core.models.report_models import AnalysisSession, GeneratedReport
from database.repositories.sessions import SessionRepository

logger = logging.getLogger(__name__)
_SUPPORTED_FORMATS = {"json", "csv", "html", "pdf"}


def _safe_stem(file_name: str) -> str:
    stem = Path(file_name).stem
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", stem).strip("._")
    return (cleaned or "analysis")[:64]


def _report_data(session: AnalysisSession) -> dict[str, Any]:
    return {
        "report": {
            "application": "PyRE Studio",
            "format_version": 1,
            "session_id": session.session_id,
            "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "analysis_timestamp": session.analyzed_at,
            "analysis_status": session.status,
        },
        "analysis": session.result(),
    }


def _render_csv(session: AnalysisSession, analysis: dict[str, Any], target: Path) -> None:
    hashes = analysis.get("hashes") or {}
    signature = analysis.get("signature") or {}
    fields = {
        "session_id": session.session_id,
        "file_name": session.file_name,
        "file_path": session.file_path,
        "file_size_bytes": session.file_size,
        "detected_file_type": session.detected_file_type,
        "mime_type": signature.get("mime_type", ""),
        "analysis_timestamp": session.analyzed_at,
        "status": session.status,
        "md5": hashes.get("md5", session.md5),
        "sha1": hashes.get("sha1", session.sha1),
        "sha256": hashes.get("sha256", session.sha256),
        "sha512": hashes.get("sha512", session.sha512),
        "extension_matches_signature": analysis.get("extension_matches_signature"),
        "warnings": " | ".join(analysis.get("warnings") or []),
    }
    # Prevent spreadsheet applications from treating untrusted metadata as formulas.
    fields = {
        key: _spreadsheet_safe(value)
        for key, value in fields.items()
    }
    with target.open("w", encoding="utf-8-sig", newline="") as file_obj:
        writer = csv.DictWriter(file_obj, fieldnames=list(fields))
        writer.writeheader()
        writer.writerow(fields)


def _spreadsheet_safe(value: Any) -> Any:
    if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + value
    return value


def _render_html(session: AnalysisSession, payload: dict[str, Any], target: Path) -> None:
    analysis = payload["analysis"]
    metadata = analysis.get("metadata") or {}
    signature = analysis.get("signature") or {}
    hashes = analysis.get("hashes") or {}

    def row(label: str, value: Any) -> str:
        return f"<tr><th>{html.escape(label)}</th><td>{html.escape(str(value if value is not None else ''))}</td></tr>"

    observations = "".join([
        row("File name", metadata.get("file_name", session.file_name)),
        row("Path", metadata.get("file_path", session.file_path)),
        row("Size in bytes", metadata.get("size_bytes", session.file_size)),
        row("Detected type", signature.get("name", session.detected_file_type)),
        row("MIME type", signature.get("mime_type", "")),
        row("Magic preview (hex)", analysis.get("magic_preview_hex", "")),
        row("Analysis timestamp", session.analyzed_at),
        row("SHA-256", hashes.get("sha256", session.sha256)),
        row("SHA-512", hashes.get("sha512", session.sha512)),
        row("MD5", hashes.get("md5", session.md5)),
        row("SHA-1", hashes.get("sha1", session.sha1)),
    ])
    warning_items = "".join(f"<li>{html.escape(str(item))}</li>" for item in (analysis.get("warnings") or []))
    if not warning_items:
        warning_items = "<li>None reported by the file analysis.</li>"
    extension_note = html.escape(str(analysis.get("extension_comparison_message", "Unavailable")))
    title = html.escape(session.file_name)
    document = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>PyRE Studio report — {title}</title>
<style>body{{font:15px/1.5 system-ui,sans-serif;max-width:1000px;margin:2rem auto;padding:0 1rem;color:#202431}}
h1,h2{{color:#34456b}}table{{border-collapse:collapse;width:100%;overflow-wrap:anywhere}}th,td{{text-align:left;padding:.55rem;border-bottom:1px solid #d9deea;vertical-align:top}}th{{width:12rem}}
.note{{background:#f2f5fa;padding:1rem;border-left:4px solid #7086b7}}footer{{margin-top:2rem;color:#555}}</style></head><body>
<h1>PyRE Studio Static Analysis Report</h1><p>Session: {html.escape(session.session_id)} · Generated: {html.escape(payload['report']['generated_at'])}</p>
<h2>Observed file metadata</h2><table>{observations}</table>
<h2>Interpretation</h2><p>{extension_note}</p><p class="note">Signature and extension comparisons are heuristic observations. They do not establish whether a file is safe or malicious.</p>
<h2>Warnings and limitations</h2><ul>{warning_items}</ul>
<footer>Generated by PyRE Studio. Analyzed file contents are not included in this report.</footer></body></html>"""
    target.write_text(document, encoding="utf-8")


def _render_pdf(session: AnalysisSession, payload: dict[str, Any], target: Path) -> None:
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import letter
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.lib.units import inch
        from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    except ImportError as exc:
        raise ConfigurationError(
            "PDF export requires ReportLab. Install it with: python -m pip install 'pyre-studio[reports]'"
        ) from exc

    analysis = payload["analysis"]
    metadata = analysis.get("metadata") or {}
    hashes = analysis.get("hashes") or {}
    signature = analysis.get("signature") or {}
    styles = getSampleStyleSheet()
    story: list[Any] = [Paragraph("PyRE Studio Static Analysis Report", styles["Title"]), Spacer(1, 0.18 * inch)]
    story.append(Paragraph(f"Session ID: {xml_escape(session.session_id)}", styles["BodyText"]))
    story.append(Paragraph(f"Analysis timestamp: {xml_escape(session.analyzed_at)}", styles["BodyText"]))
    story.append(Spacer(1, 0.15 * inch))
    rows = [[Paragraph("Observed field", styles["Heading4"]), Paragraph("Value", styles["Heading4"])]]
    values = [
        ("File name", metadata.get("file_name", session.file_name)),
        ("Path", metadata.get("file_path", session.file_path)),
        ("Size in bytes", metadata.get("size_bytes", session.file_size)),
        ("Detected type", signature.get("name", session.detected_file_type)),
        ("MIME type", signature.get("mime_type", "")),
        ("SHA-256", hashes.get("sha256", session.sha256)),
        ("SHA-512", hashes.get("sha512", session.sha512)),
        ("MD5", hashes.get("md5", session.md5)),
        ("SHA-1", hashes.get("sha1", session.sha1)),
    ]
    rows.extend([[Paragraph(xml_escape(str(key)), styles["BodyText"]), Paragraph(xml_escape(str(value)), styles["BodyText"])] for key, value in values])
    table = Table(rows, colWidths=[1.55 * inch, 5.35 * inch], repeatRows=1)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e9edf5")),
        ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#b7c0d0")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.extend([Paragraph("Observed metadata and hashes", styles["Heading2"]), table, Spacer(1, 0.2 * inch)])
    story.append(Paragraph("Interpretation", styles["Heading2"]))
    story.append(Paragraph(xml_escape(str(analysis.get("extension_comparison_message", "Unavailable"))), styles["BodyText"]))
    story.append(Paragraph("Signature and extension comparisons are heuristic observations; they do not establish whether a file is safe or malicious.", styles["BodyText"]))
    story.append(Spacer(1, 0.15 * inch))
    story.append(Paragraph("Warnings and limitations", styles["Heading2"]))
    warnings = analysis.get("warnings") or ["None reported by the file analysis."]
    story.extend(Paragraph("• " + xml_escape(str(item)), styles["BodyText"]) for item in warnings)
    story.append(Spacer(1, 0.2 * inch))
    story.append(Paragraph("Analyzed file contents are not included in this report.", styles["Italic"]))
    SimpleDocTemplate(str(target), pagesize=letter, title=f"PyRE Studio — {session.file_name}").build(story)


class ReportService:
    """Generate reports inside a managed per-user directory and track references."""

    def __init__(self, repository: SessionRepository, output_dir: str | Path | None = None) -> None:
        self.repository = repository
        self.output_dir = Path(output_dir) if output_dir else repository.database_path.parent / "reports"

    def generate(self, session_id: str, report_format: str) -> GeneratedReport:
        report_format = report_format.lower().lstrip(".")
        if report_format not in _SUPPORTED_FORMATS:
            raise ValidationError(f"Unsupported report format: {report_format}")
        session = self.repository.get_session(session_id)
        if session is None:
            raise ValidationError("The selected analysis session no longer exists.")

        report_dir = self.output_dir / session.session_id
        file_name = f"{_safe_stem(session.file_name)}_{session.session_id[:8]}.{report_format}"
        target = report_dir / file_name
        report_dir.mkdir(parents=True, exist_ok=True)
        temp_handle = tempfile.NamedTemporaryFile(prefix=".report-", suffix=f".{report_format}.tmp", dir=report_dir, delete=False)
        temp_path = Path(temp_handle.name)
        temp_handle.close()
        payload = _report_data(session)
        try:
            analysis = payload["analysis"]
            if report_format == "json":
                temp_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
            elif report_format == "csv":
                _render_csv(session, analysis, temp_path)
            elif report_format == "html":
                _render_html(session, payload, temp_path)
            else:
                _render_pdf(session, payload, temp_path)
            temp_path.replace(target)
            return self.repository.record_report(session_id, report_format, target)
        except (OSError, ValueError, ConfigurationError, ValidationError, AnalysisError):
            temp_path.unlink(missing_ok=True)
            target.unlink(missing_ok=True)
            raise
        except Exception as exc:
            temp_path.unlink(missing_ok=True)
            target.unlink(missing_ok=True)
            logger.exception("Failed generating %s report for session %s", report_format, session_id)
            raise AnalysisError(f"Could not generate {report_format.upper()} report: {exc}") from exc

    def delete_managed_reports(self, reports: list[GeneratedReport]) -> int:
        """Remove tracked files only when their resolved paths are beneath our report root."""
        root = self.output_dir.resolve()
        deleted = 0
        for report in reports:
            path = Path(report.path).resolve()
            if not path.is_relative_to(root):
                logger.warning("Skipped report cleanup outside managed directory: %s", path)
                continue
            try:
                if path.is_file():
                    path.unlink()
                    deleted += 1
                parent = path.parent
                while parent != root and parent.is_relative_to(root) and parent.is_dir() and not any(parent.iterdir()):
                    parent.rmdir()
                    parent = parent.parent
            except OSError:
                logger.exception("Could not remove generated report %s", path)
        return deleted
