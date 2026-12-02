"""Dashboard Page for PyRE Studio."""

from __future__ import annotations

import platform
import sys

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from app.constants import (
    APP_NAME,
    APP_SUBTITLE,
    APP_VERSION,
    DISCLAIMER_TEXT,
    PAGE_DASHBOARD,
    PAGE_DISASSEMBLER,
    PAGE_FILE_ANALYZER,
    PAGE_HISTORY,
    PAGE_HEX_VIEWER,
    PAGE_PE_ANALYZER,
    PAGE_PYTHON_ANALYZER,
    PAGE_STRING_EXTRACTOR,
)
from core.dependency_checker import check_module_installed
from ui.widgets.quick_action_card import QuickActionCard
from ui.widgets.stat_card import StatCard
from ui.widgets.status_banner import StatusBanner


class DashboardPage(QWidget):
    """Main overview dashboard with quick actions, real stats, and empty states."""

    open_file_requested = Signal()
    navigate_requested = Signal(str)

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.module_id = PAGE_DASHBOARD

        self._init_ui()

    def _init_ui(self) -> None:
        scroll = QScrollArea(self)
        scroll.setWidgetResizable(True)
        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setContentsMargins(32, 28, 32, 28)
        layout.setSpacing(24)

        # Welcome Header Banner
        header_layout = QHBoxLayout()
        header_layout.setSpacing(16)

        title_layout = QVBoxLayout()
        title_layout.setSpacing(4)

        app_title_lbl = QLabel(f"{APP_NAME} <span style='font-size: 14px; color: #89b4fa;'>v{APP_VERSION}</span>")
        app_title_lbl.setProperty("class", "page-title")

        app_desc_lbl = QLabel(APP_SUBTITLE)
        app_desc_lbl.setProperty("class", "page-subtitle")

        title_layout.addWidget(app_title_lbl)
        title_layout.addWidget(app_desc_lbl)

        header_layout.addLayout(title_layout, 1)

        # Primary Open File Action
        self._btn_open_file = QPushButton("Open File for Analysis")
        self._btn_open_file.setProperty("class", "primary-btn")
        self._btn_open_file.setCursor(Qt.PointingHandCursor)
        self._btn_open_file.setMinimumHeight(38)
        self._btn_open_file.clicked.connect(self.open_file_requested.emit)
        header_layout.addWidget(self._btn_open_file)

        layout.addLayout(header_layout)

        # Security Disclaimer Banner
        security_banner = StatusBanner(
            title="Safe Static Analysis Guarantee",
            message=DISCLAIMER_TEXT,
            banner_type="info",
        )
        layout.addWidget(security_banner)

        # Stat Cards
        stats_layout = QHBoxLayout()
        stats_layout.setSpacing(16)

        self._stat_files = StatCard(
            title="Total Files Analyzed",
            value="0",
            subtitle="Saved analysis sessions",
        )
        self._stat_engines = StatCard(
            title="Analysis Modules",
            value="7 Modules",
            subtitle="Phase 1 Foundation active",
        )
        self._stat_status = StatCard(
            title="Core Engine Mode",
            value="Static Only",
            subtitle="Non-executing, read-only inspection",
        )

        stats_layout.addWidget(self._stat_files)
        stats_layout.addWidget(self._stat_engines)
        stats_layout.addWidget(self._stat_status)

        layout.addLayout(stats_layout)

        # Quick Access Grid
        qa_header = QLabel("Core Analysis Modules")
        qa_header.setProperty("class", "section-header")
        layout.addWidget(qa_header)

        grid = QGridLayout()
        grid.setSpacing(14)

        cards_info = [
            (
                PAGE_FILE_ANALYZER,
                "File Analyzer",
                "Inspect file signatures, metadata, magic bytes, and chunked cryptographic hashes.",
                "Phase 2",
            ),
            (
                PAGE_HEX_VIEWER,
                "Hexadecimal Viewer",
                "Paged hex and ASCII inspection with bounded reads and pattern searching.",
                "Phase 3",
            ),
            (
                PAGE_STRING_EXTRACTOR,
                "String Extractor",
                "Extract printable ASCII, UTF-8, and UTF-16LE strings with file offsets.",
                "Phase 4",
            ),
            (
                PAGE_PE_ANALYZER,
                "Windows PE Analyzer",
                "Deep inspection of DOS, COFF, Optional headers, imports, exports, and sections.",
                "Phase 5",
            ),
            (
                PAGE_DISASSEMBLER,
                "Disassembler",
                "Static machine code disassembly for x86 and x86-64 using the Capstone engine.",
                "Phase 6",
            ),
            (
                PAGE_PYTHON_ANALYZER,
                "Python Bytecode Analyzer",
                "Inspect .pyc headers, code objects, names, constants, and dis bytecode.",
                "Phase 7",
            ),
        ]

        for idx, (mod_id, title, desc, badge) in enumerate(cards_info):
            card = QuickActionCard(
                module_id=mod_id,
                title=title,
                description=desc,
                badge_text=badge,
            )
            card.clicked.connect(self.navigate_requested.emit)
            row = idx // 3
            col = idx % 3
            grid.addWidget(card, row, col)

        layout.addLayout(grid)

        # Recent Sessions
        recent_hdr = QLabel("Recent Analysis Sessions")
        recent_hdr.setProperty("class", "section-header")
        layout.addWidget(recent_hdr)

        self._recent_sessions = QListWidget()
        self._recent_sessions.setProperty("class", "card")
        self._recent_sessions.setMaximumHeight(180)
        self._recent_sessions.itemDoubleClicked.connect(lambda _item: self.navigate_requested.emit(PAGE_HISTORY))
        layout.addWidget(self._recent_sessions)

        # Environment & System Status Card
        sys_frame = QFrame()
        sys_frame.setProperty("class", "card")
        sys_layout = QHBoxLayout(sys_frame)
        sys_layout.setContentsMargins(16, 12, 16, 12)

        py_ver = sys.version.split()[0]
        os_name = f"{platform.system()} {platform.release()} ({platform.machine()})"

        _, pyside_ver = check_module_installed("PySide6")
        pyside_str = pyside_ver or "Installed"

        env_label = QLabel(
            f"<b>Environment:</b> Python {py_ver} &nbsp;|&nbsp; "
            f"<b>Qt:</b> PySide6 {pyside_str} &nbsp;|&nbsp; "
            f"<b>OS:</b> {os_name}"
        )
        env_label.setStyleSheet("color: #a6adc8; font-size: 11px;")
        sys_layout.addWidget(env_label)
        sys_layout.addStretch()

        layout.addWidget(sys_frame)
        layout.addStretch()

        root_layout = QVBoxLayout(self)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.addWidget(scroll)
        scroll.setWidget(container)

    def update_history(self, count: int, sessions) -> None:
        """Refresh the persisted analysis count and recent session list."""
        self._stat_files.set_value(str(count))
        self._stat_files.set_subtitle("Saved analysis sessions")
        self._recent_sessions.clear()
        if not sessions:
            self._recent_sessions.addItem("No analysis sessions yet. Open a file to begin.")
            return
        for session in sessions:
            self._recent_sessions.addItem(
                f"{session.analyzed_at}  |  {session.file_name}  |  {session.detected_file_type}  |  SHA-256 {session.sha256[:12]}"
            )

    def set_history_unavailable(self) -> None:
        """Show an honest state when the local history database cannot be opened."""
        self._stat_files.set_value("—")
        self._stat_files.set_subtitle("History storage unavailable")
        self._recent_sessions.clear()
        self._recent_sessions.addItem("Analysis history could not be loaded.")
