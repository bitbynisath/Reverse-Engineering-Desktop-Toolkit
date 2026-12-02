"""Report generation and report-reference management screen."""

from __future__ import annotations

import logging
import sqlite3

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QComboBox,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from app.constants import PAGE_REPORTS
from core.exceptions import PyREStudioError
from database.repositories.sessions import SessionRepository
from reports.report_service import ReportService

logger = logging.getLogger(__name__)


class ReportsPage(QWidget):
    """Generate JSON, CSV, HTML, and optional PDF reports for saved sessions."""

    def __init__(
        self,
        repository: SessionRepository | None = None,
        report_service: ReportService | None = None,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.module_id = PAGE_REPORTS
        self.repository = repository or SessionRepository()
        self.report_service = report_service or ReportService(self.repository)

        root = QVBoxLayout(self)
        root.setContentsMargins(28, 24, 28, 24)
        root.setSpacing(14)
        title = QLabel("Analysis Reports")
        title.setProperty("class", "page-title")
        root.addWidget(title)
        subtitle = QLabel("Generate readable reports from saved static-analysis observations. Reports do not include analyzed file contents.")
        subtitle.setProperty("class", "page-subtitle")
        subtitle.setWordWrap(True)
        root.addWidget(subtitle)

        controls = QHBoxLayout()
        self.session_combo = QComboBox()
        self.session_combo.setMinimumWidth(420)
        self.session_combo.currentIndexChanged.connect(self.refresh_reports)
        controls.addWidget(self.session_combo, 1)
        self.format_combo = QComboBox()
        self.format_combo.addItems(["JSON", "CSV", "HTML", "PDF"])
        controls.addWidget(self.format_combo)
        self.generate_button = QPushButton("Generate Report")
        self.generate_button.clicked.connect(self._generate)
        controls.addWidget(self.generate_button)
        self.refresh_button = QPushButton("Refresh")
        self.refresh_button.clicked.connect(self.refresh_sessions)
        controls.addWidget(self.refresh_button)
        root.addLayout(controls)

        self.status_label = QLabel("")
        self.status_label.setTextFormat(Qt.PlainText)
        self.status_label.setWordWrap(True)
        root.addWidget(self.status_label)

        self.reports_table = QTableWidget(0, 3)
        self.reports_table.setHorizontalHeaderLabels(["Format", "Generated", "Managed report path"])
        self.reports_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.reports_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.reports_table.setAlternatingRowColors(True)
        root.addWidget(self.reports_table, 1)
        self.refresh_sessions()

    def refresh_sessions(self, *_args) -> None:
        selected_id = self.session_combo.currentData() if self.session_combo.count() else None
        self.session_combo.blockSignals(True)
        self.session_combo.clear()
        try:
            sessions = self.repository.list_sessions(limit=500)
            for session in sessions:
                label = f"{session.file_name} — {session.analyzed_at} — SHA-256 {session.sha256[:12]}"
                self.session_combo.addItem(label, session.session_id)
            if selected_id:
                index = self.session_combo.findData(selected_id)
                if index >= 0:
                    self.session_combo.setCurrentIndex(index)
            self.status_label.setText(
                "PDF export needs the optional ReportLab dependency (pip install -e '.[reports]')."
                if not _reportlab_available() else "Generated reports are kept in PyRE Studio's per-user reports directory."
            )
            self.generate_button.setEnabled(self.session_combo.count() > 0)
        except (OSError, sqlite3.Error, PyREStudioError) as exc:
            logger.warning("Could not load report sessions: %s", exc)
            self.status_label.setText(f"Report history is unavailable: {exc}")
            self.generate_button.setEnabled(False)
        finally:
            self.session_combo.blockSignals(False)
        self.refresh_reports()

    def refresh_reports(self, *_args) -> None:
        session_id = self.session_combo.currentData()
        try:
            reports = self.repository.list_reports(str(session_id)) if session_id else []
        except (OSError, sqlite3.Error) as exc:
            self.status_label.setText(f"Could not load generated report references: {exc}")
            reports = []
        self.reports_table.setRowCount(len(reports))
        for row, report in enumerate(reports):
            values = (report.format.upper(), report.generated_at, report.path)
            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                item.setToolTip(value)
                self.reports_table.setItem(row, column, item)

    def _generate(self) -> None:
        session_id = self.session_combo.currentData()
        if not session_id:
            return
        report_format = self.format_combo.currentText().lower()
        try:
            report = self.report_service.generate(str(session_id), report_format)
            self.status_label.setText(f"{report.format.upper()} report generated: {report.path}")
            self.refresh_reports()
        except (OSError, sqlite3.Error, PyREStudioError) as exc:
            logger.info("Could not generate %s report: %s", report_format, exc)
            self.status_label.setText(f"Report generation failed: {exc}")


def _reportlab_available() -> bool:
    """Check the optional PDF dependency without importing it into the app."""
    import importlib.util

    try:
        return importlib.util.find_spec("reportlab") is not None
    except (ImportError, ValueError):
        return False
