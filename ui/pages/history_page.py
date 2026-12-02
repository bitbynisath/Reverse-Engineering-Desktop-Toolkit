"""Searchable SQLite history with safe report cleanup controls."""

from __future__ import annotations

import json
import logging
import sqlite3

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from app.constants import PAGE_HISTORY
from core.exceptions import PyREStudioError
from database.repositories.sessions import SessionRepository
from reports.report_service import ReportService

logger = logging.getLogger(__name__)


class HistoryPage(QWidget):
    """Browse, search, inspect, and remove saved analysis records."""

    history_changed = Signal()

    def __init__(
        self,
        repository: SessionRepository | None = None,
        report_service: ReportService | None = None,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.module_id = PAGE_HISTORY
        self.repository = repository or SessionRepository()
        self.report_service = report_service or ReportService(self.repository)

        root = QVBoxLayout(self)
        root.setContentsMargins(28, 24, 28, 24)
        root.setSpacing(14)
        title = QLabel("Analysis History")
        title.setProperty("class", "page-title")
        root.addWidget(title)
        subtitle = QLabel("Search persisted analysis sessions by name, path, hash, detected type, or date.")
        subtitle.setProperty("class", "page-subtitle")
        subtitle.setWordWrap(True)
        root.addWidget(subtitle)

        controls = QHBoxLayout()
        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Search file, SHA-256, type, or timestamp…")
        self.search_input.textChanged.connect(self.refresh)
        controls.addWidget(self.search_input, 1)
        self.refresh_button = QPushButton("Refresh")
        self.refresh_button.clicked.connect(self.refresh)
        controls.addWidget(self.refresh_button)
        self.delete_button = QPushButton("Delete Selected")
        self.delete_button.setEnabled(False)
        self.delete_button.clicked.connect(self._delete_selected)
        controls.addWidget(self.delete_button)
        self.delete_all_button = QPushButton("Delete All History")
        self.delete_all_button.clicked.connect(self._delete_all)
        controls.addWidget(self.delete_all_button)
        root.addLayout(controls)

        self.status_label = QLabel("")
        self.status_label.setTextFormat(Qt.PlainText)
        self.status_label.setWordWrap(True)
        root.addWidget(self.status_label)

        self.table = QTableWidget(0, 6)
        self.table.setHorizontalHeaderLabels(["Analyzed", "File", "Size", "Detected Type", "SHA-256", "Status"])
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setSelectionMode(QTableWidget.SingleSelection)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.setSortingEnabled(True)
        self.table.itemSelectionChanged.connect(self._update_actions)
        self.table.cellDoubleClicked.connect(self._show_details)
        root.addWidget(self.table, 1)
        self.refresh()

    def refresh(self, *_args) -> None:
        try:
            sessions = self.repository.list_sessions(self.search_input.text() if hasattr(self, "search_input") else "")
        except (OSError, sqlite3.Error, PyREStudioError) as exc:
            logger.warning("Could not load analysis history: %s", exc)
            self.status_label.setText(f"History storage is unavailable: {exc}")
            self.table.setRowCount(0)
            self._update_actions()
            return

        self.table.setSortingEnabled(False)
        self.table.setRowCount(len(sessions))
        for row, session in enumerate(sessions):
            values = (
                session.analyzed_at,
                session.file_name,
                f"{session.file_size:,} bytes",
                session.detected_file_type,
                session.sha256,
                session.status,
            )
            for column, value in enumerate(values):
                item = QTableWidgetItem(str(value))
                item.setData(Qt.UserRole, session.session_id)
                if column in (2, 4):
                    item.setToolTip(str(value))
                self.table.setItem(row, column, item)
        self.table.setSortingEnabled(True)
        self.status_label.setText(f"{len(sessions)} session(s) shown (maximum 500). Original analyzed files are never removed.")
        self._update_actions()

    def _selected_session_id(self) -> str | None:
        row = self.table.currentRow()
        item = self.table.item(row, 0) if row >= 0 else None
        return str(item.data(Qt.UserRole)) if item else None

    def _update_actions(self) -> None:
        self.delete_button.setEnabled(self._selected_session_id() is not None)

    def _show_details(self, row: int, _column: int) -> None:
        item = self.table.item(row, 0)
        session_id = str(item.data(Qt.UserRole)) if item else ""
        if not session_id:
            return
        try:
            session = self.repository.get_session(session_id)
        except (OSError, sqlite3.Error) as exc:
            self._show_error(str(exc))
            return
        if session is None:
            self.refresh()
            return
        details = {
            "session_id": session.session_id,
            "file_name": session.file_name,
            "file_path": session.file_path,
            "file_size": session.file_size,
            "detected_file_type": session.detected_file_type,
            "analyzed_at": session.analyzed_at,
            "status": session.status,
            "sha256": session.sha256,
            "findings": session.result(),
        }
        dialog = QMessageBox(self)
        dialog.setWindowTitle("Analysis Session Details")
        dialog.setTextFormat(Qt.PlainText)
        dialog.setText(json.dumps(details, indent=2, ensure_ascii=False))
        dialog.setStandardButtons(QMessageBox.Ok)
        dialog.exec()

    def _delete_selected(self) -> None:
        session_id = self._selected_session_id()
        if not session_id:
            return
        answer = QMessageBox.question(
            self, "Delete History Record",
            "Delete this analysis record and its PyRE Studio generated reports? The original analyzed file will not be touched.",
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No,
        )
        if answer != QMessageBox.Yes:
            return
        try:
            reports = self.repository.delete_session(session_id)
            removed = self.report_service.delete_managed_reports(reports)
            self.status_label.setText(f"History record deleted. Removed {removed} managed report(s). Original files were left untouched.")
            self.refresh()
            self.history_changed.emit()
        except (OSError, sqlite3.Error, PyREStudioError) as exc:
            self._show_error(str(exc))

    def _delete_all(self) -> None:
        answer = QMessageBox.question(
            self, "Delete All History",
            "Delete all analysis history and PyRE Studio generated reports? Original analyzed files will not be touched.",
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No,
        )
        if answer != QMessageBox.Yes:
            return
        try:
            reports = self.repository.delete_all_sessions()
            removed = self.report_service.delete_managed_reports(reports)
            self.status_label.setText(f"All history deleted. Removed {removed} managed report(s). Original files were left untouched.")
            self.refresh()
            self.history_changed.emit()
        except (OSError, sqlite3.Error, PyREStudioError) as exc:
            self._show_error(str(exc))

    def _show_error(self, text: str) -> None:
        dialog = QMessageBox(self)
        dialog.setIcon(QMessageBox.Warning)
        dialog.setWindowTitle("History operation failed")
        dialog.setTextFormat(Qt.PlainText)
        dialog.setText(text)
        dialog.exec()
