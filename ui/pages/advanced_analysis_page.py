"""Advanced analysis screen; ELF inspection is active and later tools stay labeled."""

from __future__ import annotations

import logging
import math
from pathlib import Path

from PySide6.QtCore import QPointF, Qt
from PySide6.QtWidgets import (
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QComboBox,
    QGraphicsScene,
    QGraphicsView,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)
from PySide6.QtGui import QBrush, QColor, QPen, QPolygonF

from analyzers.elf_analyzer import parse_elf
from analyzers.apk_analyzer import parse_apk
from analyzers.macho_analyzer import parse_macho
from analyzers.entropy_analyzer import analyze_entropy
from analyzers.comparison_analyzer import compare_files
from analyzers.yara_analyzer import scan_yara
from analyzers.control_flow_analyzer import build_control_flow
from workers.advanced_worker import AdvancedAnalysisWorker
from app.constants import PAGE_ADVANCED_ANALYSIS
from core.exceptions import PyREStudioError

logger = logging.getLogger(__name__)


class AdvancedAnalysisPage(QWidget):
    """Static inspectors for ELF, APK, and thin Mach-O files."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.module_id = PAGE_ADVANCED_ANALYSIS
        self._file_path: Path | None = None
        self._format_paths: dict[str, Path | None] = {"apk": None, "macho": None}
        self._tool_paths: dict[str, Path | None] = {
            "entropy": None, "compare_left": None, "compare_right": None,
            "yara_target": None, "yara_rules": None, "cfg": None,
        }
        self._active_workers: dict[str, AdvancedAnalysisWorker] = {}

        root = QVBoxLayout(self)
        root.setContentsMargins(28, 24, 28, 24)
        root.setSpacing(14)

        title = QLabel("Advanced Analysis")
        title.setProperty("class", "page-title")
        root.addWidget(title)
        subtitle = QLabel("Phase 8 is in progress. ELF header and section inspection is available below.")
        subtitle.setWordWrap(True)
        subtitle.setProperty("class", "page-subtitle")
        root.addWidget(subtitle)

        self.tabs = QTabWidget()
        root.addWidget(self.tabs, 1)

        elf_tab = QWidget()
        elf_layout = QVBoxLayout(elf_tab)
        file_row = QHBoxLayout()
        self.path_label = QLabel("No ELF file selected")
        self.path_label.setTextFormat(Qt.PlainText)
        self.path_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.browse_button = QPushButton("Select ELF File…")
        self.browse_button.clicked.connect(self._browse)
        self.analyze_button = QPushButton("Inspect ELF")
        self.analyze_button.setEnabled(False)
        self.analyze_button.clicked.connect(self._analyze)
        file_row.addWidget(self.path_label, 1)
        file_row.addWidget(self.browse_button)
        file_row.addWidget(self.analyze_button)
        elf_layout.addLayout(file_row)

        self.summary = QLabel("Choose an ELF file to inspect its static metadata.")
        self.summary.setTextFormat(Qt.PlainText)
        self.summary.setWordWrap(True)
        self.summary.setFrameShape(QFrame.StyledPanel)
        elf_layout.addWidget(self.summary)

        self.sections_table = QTableWidget(0, 6)
        self.sections_table.setHorizontalHeaderLabels(["Name", "Type", "Address", "Offset", "Size", "Flags"])
        self.sections_table.setSortingEnabled(True)
        self.sections_table.setAlternatingRowColors(True)
        elf_layout.addWidget(self.sections_table, 1)

        self.warnings = QLabel("")
        self.warnings.setTextFormat(Qt.PlainText)
        self.warnings.setWordWrap(True)
        elf_layout.addWidget(self.warnings)
        self.tabs.addTab(elf_tab, "ELF")

        self.apk_widgets = self._create_format_tab("apk", "APK", "Select APK file…")
        self.macho_widgets = self._create_format_tab("macho", "Mach-O", "Select thin Mach-O file…")
        self.tabs.addTab(self.apk_widgets["tab"], "APK")
        self.tabs.addTab(self.macho_widgets["tab"], "Mach-O")

        self.entropy_widgets = self._create_file_tool_tab(
            "entropy", "Entropy", ["Offset", "Bytes", "Entropy (bits/byte)"]
        )
        self.tabs.addTab(self.entropy_widgets["tab"], "Entropy")
        self._create_compare_tab()
        self._create_yara_tab()
        self._create_control_flow_tab()

        later = QLabel("Entropy, comparison, YARA, and control-flow tools are available in their tabs. Findings are static observations, not safety verdicts.")
        later.setWordWrap(True)
        later.setProperty("class", "page-subtitle")
        root.addWidget(later)

    def _create_format_tab(self, kind: str, title: str, browse_label: str) -> dict[str, QWidget]:
        """Create a simple metadata table for an advanced format analyzer."""
        tab = QWidget()
        layout = QVBoxLayout(tab)
        row = QHBoxLayout()
        path_label = QLabel(f"No {title} file selected")
        path_label.setTextFormat(Qt.PlainText)
        path_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        browse = QPushButton(browse_label)
        browse.clicked.connect(lambda _checked=False, selected=kind: self._browse_format(selected))
        analyze = QPushButton(f"Inspect {title}")
        analyze.setEnabled(False)
        analyze.clicked.connect(lambda _checked=False, selected=kind: self._analyze_format(selected))
        row.addWidget(path_label, 1)
        row.addWidget(browse)
        row.addWidget(analyze)
        layout.addLayout(row)
        summary = QLabel(f"Choose a {title} file to inspect static metadata.")
        summary.setTextFormat(Qt.PlainText)
        summary.setWordWrap(True)
        summary.setFrameShape(QFrame.StyledPanel)
        layout.addWidget(summary)
        table = QTableWidget(0, 3)
        table.setHorizontalHeaderLabels(["Item", "Type", "Details"])
        table.setAlternatingRowColors(True)
        table.setSortingEnabled(True)
        layout.addWidget(table, 1)
        warnings = QLabel("")
        warnings.setTextFormat(Qt.PlainText)
        warnings.setWordWrap(True)
        layout.addWidget(warnings)
        return {"tab": tab, "path": path_label, "browse": browse, "analyze": analyze,
                "summary": summary, "table": table, "warnings": warnings}

    def _create_file_tool_tab(self, kind: str, title: str, headers: list[str]) -> dict[str, QWidget]:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        row = QHBoxLayout()
        path_label = QLabel(f"No file selected for {title.lower()} analysis")
        path_label.setTextFormat(Qt.PlainText)
        browse = QPushButton("Select File…")
        browse.clicked.connect(lambda _checked=False, selected=kind: self._select_tool_file(selected))
        action = QPushButton(f"Analyze {title}")
        action.setEnabled(False)
        action.clicked.connect(lambda _checked=False, selected=kind: self._run_tool(selected))
        row.addWidget(path_label, 1)
        row.addWidget(browse)
        row.addWidget(action)
        layout.addLayout(row)
        summary = QLabel(f"Choose a file to run {title.lower()} analysis.")
        summary.setTextFormat(Qt.PlainText)
        summary.setWordWrap(True)
        layout.addWidget(summary)
        table = QTableWidget(0, len(headers))
        table.setHorizontalHeaderLabels(headers)
        table.setAlternatingRowColors(True)
        layout.addWidget(table, 1)
        warnings = QLabel("")
        warnings.setTextFormat(Qt.PlainText)
        warnings.setWordWrap(True)
        layout.addWidget(warnings)
        widgets = {"tab": tab, "path": path_label, "action": action, "summary": summary,
                   "table": table, "warnings": warnings}
        if kind == "cfg":
            widgets["mode"] = QComboBox()
            widgets["mode"].addItems(["64-bit", "32-bit"])
        self._tool_widgets = getattr(self, "_tool_widgets", {})
        self._tool_widgets[kind] = widgets
        return widgets

    def _create_compare_tab(self) -> None:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        self._compare_labels: dict[str, QLabel] = {}
        for key, title in (("compare_left", "First file"), ("compare_right", "Second file")):
            row = QHBoxLayout()
            label = QLabel(f"{title}: not selected")
            label.setTextFormat(Qt.PlainText)
            button = QPushButton(f"Select {title}")
            button.clicked.connect(lambda _checked=False, selected=key: self._select_tool_file(selected))
            row.addWidget(label, 1)
            row.addWidget(button)
            layout.addLayout(row)
            self._compare_labels[key] = label
        self.compare_button = QPushButton("Compare Files")
        self.compare_button.setEnabled(False)
        self.compare_button.clicked.connect(lambda: self._run_tool("compare"))
        layout.addWidget(self.compare_button)
        self.compare_summary = QLabel("Compares files byte-for-byte using bounded reads.")
        self.compare_summary.setTextFormat(Qt.PlainText)
        self.compare_summary.setWordWrap(True)
        layout.addWidget(self.compare_summary)
        self.compare_table = QTableWidget(0, 2)
        self.compare_table.setHorizontalHeaderLabels(["Start offset", "End offset (exclusive)"])
        self.compare_table.setAlternatingRowColors(True)
        layout.addWidget(self.compare_table, 1)
        self.tabs.addTab(tab, "Compare")

    def _create_yara_tab(self) -> None:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        self._yara_labels: dict[str, QLabel] = {}
        for key, title in (("yara_target", "Target file"), ("yara_rules", "YARA rules file")):
            row = QHBoxLayout()
            label = QLabel(f"{title}: not selected")
            label.setTextFormat(Qt.PlainText)
            button = QPushButton(f"Select {title}")
            button.clicked.connect(lambda _checked=False, selected=key: self._select_tool_file(selected))
            row.addWidget(label, 1)
            row.addWidget(button)
            layout.addLayout(row)
            self._yara_labels[key] = label
        self.yara_button = QPushButton("Scan with YARA")
        self.yara_button.setEnabled(False)
        self.yara_button.clicked.connect(lambda: self._run_tool("yara"))
        layout.addWidget(self.yara_button)
        self.yara_summary = QLabel("YARA is an optional dependency. Matches are rule observations, not a malware verdict.")
        self.yara_summary.setTextFormat(Qt.PlainText)
        self.yara_summary.setWordWrap(True)
        layout.addWidget(self.yara_summary)
        self.yara_table = QTableWidget(0, 3)
        self.yara_table.setHorizontalHeaderLabels(["Rule", "Tags", "Metadata"])
        self.yara_table.setAlternatingRowColors(True)
        layout.addWidget(self.yara_table, 1)
        self.tabs.addTab(tab, "YARA")

    def _create_control_flow_tab(self) -> None:
        widgets = self._create_file_tool_tab("cfg", "Control Flow", ["Source block", "Target block", "Edge"])
        widgets["mode"].addItems(["64-bit", "32-bit"])
        widgets["mode"].setCurrentText("64-bit")
        widgets["action"].setText("Build Graph")
        widgets["tab"].layout().insertWidget(1, widgets["mode"])
        self.cfg_graph_scene = QGraphicsScene(self)
        self.cfg_graph_view = QGraphicsView(self.cfg_graph_scene)
        self.cfg_graph_view.setMinimumHeight(180)
        widgets["tab"].layout().insertWidget(4, self.cfg_graph_view)
        self.tabs.addTab(widgets["tab"], "Control Flow")

    def _select_tool_file(self, key: str) -> None:
        title = key.replace("_", " ").title()
        file_name, _ = QFileDialog.getOpenFileName(self, f"Select {title}", "", "All files (*)")
        if not file_name:
            return
        path = Path(file_name)
        self._tool_paths[key] = path
        if key in ("compare_left", "compare_right"):
            self._compare_labels[key].setText(f"{title}: {path}")
            self.compare_button.setEnabled(all(self._tool_paths[item] for item in ("compare_left", "compare_right")))
        elif key in ("yara_target", "yara_rules"):
            self._yara_labels[key].setText(f"{title}: {path}")
            self.yara_button.setEnabled(all(self._tool_paths[item] for item in ("yara_target", "yara_rules")))
        else:
            widgets = self._tool_widgets[key]
            widgets["path"].setText(str(path))
            widgets["action"].setEnabled(True)

    def _run_tool(self, kind: str) -> None:
        if kind in self._active_workers:
            return
        operation = self._tool_operation(kind)
        worker = AdvancedAnalysisWorker(operation, self)
        self._active_workers[kind] = worker
        self._set_tool_action_enabled(kind, False)
        worker.result_ready.connect(lambda result, selected=kind: self._render_tool_result(selected, result))
        worker.error.connect(lambda error, selected=kind: self._show_tool_error(selected, error))
        worker.finished.connect(lambda selected=kind, current=worker: self._finish_tool(selected, current))
        worker.start()

    def _tool_operation(self, kind: str):
        if kind == "entropy":
            path = self._tool_paths["entropy"]
            return lambda: analyze_entropy(path, block_size=64 * 1024)
        if kind == "compare":
            left = self._tool_paths["compare_left"]
            right = self._tool_paths["compare_right"]
            return lambda: compare_files(left, right)
        if kind == "yara":
            target = self._tool_paths["yara_target"]
            rules = self._tool_paths["yara_rules"]
            return lambda: scan_yara(target, rules)
        if kind == "cfg":
            path = self._tool_paths["cfg"]
            mode = self._tool_widgets["cfg"]["mode"].currentText()
            return lambda: self._analyze_control_flow(path, mode)
        raise ValueError(f"Unknown advanced analysis operation: {kind}")

    def _analyze_control_flow(self, path: Path, mode: str):
        if path.stat().st_size > 1024 * 1024:
            raise PyREStudioError("Control-flow input is limited to 1 MiB.")
        with path.open("rb") as file_obj:
            data = file_obj.read(1024 * 1024 + 1)
        return build_control_flow(data, mode=mode)

    def _set_tool_action_enabled(self, kind: str, enabled: bool) -> None:
        if kind == "compare":
            self.compare_button.setEnabled(enabled and all(self._tool_paths[key] for key in ("compare_left", "compare_right")))
        elif kind == "yara":
            self.yara_button.setEnabled(enabled and all(self._tool_paths[key] for key in ("yara_target", "yara_rules")))
        else:
            self._tool_widgets[kind]["action"].setEnabled(enabled and self._tool_paths[kind] is not None)

    def _finish_tool(self, kind: str, worker: AdvancedAnalysisWorker) -> None:
        self._active_workers.pop(kind, None)
        self._set_tool_action_enabled(kind, True)
        worker.deleteLater()

    def _show_tool_error(self, kind: str, error: str) -> None:
        logger.info("%s analysis failed: %s", kind, error)
        message = QMessageBox(self)
        message.setIcon(QMessageBox.Warning)
        message.setWindowTitle(f"{kind.title()} analysis failed")
        message.setTextFormat(Qt.PlainText)
        message.setText(error)
        message.exec()

    def _render_tool_result(self, kind: str, result) -> None:
        try:
            if kind == "entropy":
                self._show_rows(self.entropy_widgets, [(f"0x{item.offset:x}", str(item.size), f"{item.entropy:.4f}") for item in result.blocks])
                self.entropy_widgets["summary"].setText(
                    f"{result.file_path}\n{result.bytes_processed:,}/{result.file_size:,} bytes scanned  |  "
                    f"Overall entropy: {result.overall_entropy:.4f} bits/byte"
                )
                self.entropy_widgets["warnings"].setText("Warnings: " + " ".join(result.warnings) if result.warnings else "")
            elif kind == "compare":
                self.compare_summary.setText(
                    f"{result.differing_byte_count:,} differing byte positions  |  "
                    f"sizes: {result.left_size:,} and {result.right_size:,} bytes"
                    + ("  |  additional ranges omitted" if result.truncated_ranges else "")
                )
                self.compare_table.setRowCount(len(result.ranges))
                for row, diff in enumerate(result.ranges):
                    self.compare_table.setItem(row, 0, QTableWidgetItem(f"0x{diff.start:x}"))
                    self.compare_table.setItem(row, 1, QTableWidgetItem(f"0x{diff.end:x}"))
            elif kind == "yara":
                self.yara_summary.setText(f"{len(result.matches)} YARA rule(s) matched. This is not a malware verdict.")
                self.yara_table.setRowCount(len(result.matches))
                for row, match in enumerate(result.matches):
                    self.yara_table.setItem(row, 0, QTableWidgetItem(match.rule))
                    self.yara_table.setItem(row, 1, QTableWidgetItem(", ".join(match.tags)))
                    self.yara_table.setItem(row, 2, QTableWidgetItem(str(match.meta)))
            elif kind == "cfg":
                rows = [(f"0x{edge.source:x}", f"0x{edge.target:x}", edge.kind) for edge in result.edges]
                self._show_rows(self._tool_widgets["cfg"], rows)
                self._draw_control_flow(result)
                self._tool_widgets["cfg"]["summary"].setText(
                    f"{result.instruction_count:,} instructions  |  {len(result.block_starts):,} basic block starts  |  "
                    f"{len(result.edges):,} inferred edges"
                    + ("  |  graph view limited to the first 200 blocks" if len(result.block_starts) > 200 else "")
                )
                self._tool_widgets["cfg"]["warnings"].setText("Warnings: " + " ".join(result.warnings) if result.warnings else "")
        except Exception as exc:
            self._show_tool_error(kind, str(exc))

    @staticmethod
    def _show_rows(widgets: dict[str, QWidget], rows: list[tuple[str, ...]]) -> None:
        table = widgets["table"]
        table.setSortingEnabled(False)
        table.setRowCount(len(rows))
        for row, values in enumerate(rows):
            for column, value in enumerate(values):
                table.setItem(row, column, QTableWidgetItem(value))
        table.setSortingEnabled(True)

    def _draw_control_flow(self, result) -> None:
        """Draw a compact basic-block graph; full edge data remains in the table."""
        scene = self.cfg_graph_scene
        scene.clear()
        shown = result.block_starts[:200]
        visible = set(shown)
        positions = {
            address: QPointF(90 + (index % 4) * 190, 35 + (index // 4) * 95)
            for index, address in enumerate(shown)
        }
        for edge in result.edges:
            if edge.source not in visible or edge.target not in visible:
                continue
            source, target = positions[edge.source], positions[edge.target]
            color = {"branch": "#f38ba8", "call": "#89b4fa", "fallthrough": "#a6e3a1"}.get(edge.kind, "#cdd6f4")
            dx, dy = target.x() - source.x(), target.y() - source.y()
            length = math.hypot(dx, dy) or 1.0
            ux, uy = dx / length, dy / length
            start = QPointF(source.x() + ux * 24, source.y() + uy * 24)
            tip = QPointF(target.x() - ux * 26, target.y() - uy * 26)
            scene.addLine(start.x(), start.y(), tip.x(), tip.y(), QPen(QColor(color), 2))
            base = QPointF(tip.x() - ux * 10, tip.y() - uy * 10)
            wing = QPointF(-uy * 5, ux * 5)
            scene.addPolygon(QPolygonF([tip, base + wing, base - wing]), QPen(QColor(color)), QBrush(QColor(color)))
        for address in shown:
            center = positions[address]
            rect = scene.addRect(center.x() - 62, center.y() - 22, 124, 44,
                                 QPen(QColor("#89b4fa"), 1.5), QBrush(QColor("#313244")))
            rect.setToolTip(f"Basic block at 0x{address:x}")
            label = scene.addText(f"Block\n0x{address:x}")
            label.setDefaultTextColor(QColor("#cdd6f4"))
            label.setPos(center.x() - 34, center.y() - 18)
        scene.setSceneRect(scene.itemsBoundingRect().adjusted(-24, -24, 24, 24))

    def _browse(self) -> None:
        file_name, _ = QFileDialog.getOpenFileName(self, "Select ELF file", "", "All files (*)")
        if file_name:
            self._file_path = Path(file_name)
            self.path_label.setText(str(self._file_path))
            self.analyze_button.setEnabled(True)

    def _analyze(self) -> None:
        if self._file_path is None:
            return
        try:
            result = parse_elf(self._file_path)
        except (PyREStudioError, OSError) as exc:
            logger.info("ELF inspection failed for %s: %s", self._file_path, exc)
            message = QMessageBox(self)
            message.setIcon(QMessageBox.Warning)
            message.setWindowTitle("ELF inspection failed")
            message.setTextFormat(Qt.PlainText)
            message.setText(str(exc))
            message.exec()
            return

        self.summary.setText(
            f"{result.file_path}\n{result.file_size:,} bytes  |  ELF{result.bitness}  |  "
            f"{result.byte_order}  |  {result.elf_type}  |  {result.machine}  |  "
            f"Entry point: 0x{result.entry_point:x}"
        )
        self.sections_table.setSortingEnabled(False)
        self.sections_table.setRowCount(len(result.sections))
        for row, section in enumerate(result.sections):
            values = (
                section.name,
                section.section_type,
                f"0x{section.address:x}",
                f"0x{section.offset:x}",
                str(section.size),
                ", ".join(section.flags),
            )
            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                if column in (2, 3, 4):
                    item.setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
                self.sections_table.setItem(row, column, item)
        self.sections_table.setSortingEnabled(True)
        self.warnings.setText("Warnings: " + " ".join(result.warnings) if result.warnings else "")

    def _browse_format(self, kind: str) -> None:
        title = "APK" if kind == "apk" else "Mach-O"
        file_name, _ = QFileDialog.getOpenFileName(self, f"Select {title} file", "", "All files (*)")
        if file_name:
            path = Path(file_name)
            self._format_paths[kind] = path
            self._set_format_widget(kind, "path", str(path))
            self._set_format_enabled(kind, True)

    def _set_format_widget(self, kind: str, key: str, value: str) -> None:
        widgets = self.apk_widgets if kind == "apk" else self.macho_widgets
        widgets[key].setText(value)

    def _set_format_enabled(self, kind: str, enabled: bool) -> None:
        widgets = self.apk_widgets if kind == "apk" else self.macho_widgets
        widgets["analyze"].setEnabled(enabled)

    def _analyze_format(self, kind: str) -> None:
        path = self._format_paths[kind]
        if path is None:
            return
        title = "APK" if kind == "apk" else "Mach-O"
        try:
            result = parse_apk(path) if kind == "apk" else parse_macho(path)
        except (PyREStudioError, OSError) as exc:
            logger.info("%s inspection failed for %s: %s", title, path, exc)
            message = QMessageBox(self)
            message.setIcon(QMessageBox.Warning)
            message.setWindowTitle(f"{title} inspection failed")
            message.setTextFormat(Qt.PlainText)
            message.setText(str(exc))
            message.exec()
            return

        widgets = self.apk_widgets if kind == "apk" else self.macho_widgets
        table = widgets["table"]
        if kind == "apk":
            summary = (f"{result.file_path}\n{result.file_size:,} bytes  |  {result.entry_count} archive entries  |  "
                       f"Manifest: {result.manifest_kind}  |  Package: {result.package_name or 'unknown'}  |  "
                       f"Version: {result.version_name or 'unknown'} ({result.version_code or 'unknown'})")
            rows = [(name, self._apk_entry_kind(name), "") for name in result.entries[:5000]]
            warnings = list(result.warnings)
            if len(result.entries) > 5000:
                warnings.append("Table display limited to the first 5,000 archive entries.")
        else:
            summary = (f"{result.file_path}\n{result.file_size:,} bytes  |  Mach-O{result.bitness}  |  "
                       f"{result.byte_order}  |  {result.cpu_type}  |  {result.file_type}  |  Flags: 0x{result.flags:x}")
            rows = [(command.command, command.command_hex, str(command.size)) for command in result.load_commands[:5000]]
            warnings = list(result.warnings)
            if len(result.load_commands) > 5000:
                warnings.append("Table display limited to the first 5,000 load commands.")
        widgets["summary"].setText(summary)
        table.setSortingEnabled(False)
        table.setRowCount(len(rows))
        for row_index, values in enumerate(rows):
            for column, value in enumerate(values):
                table.setItem(row_index, column, QTableWidgetItem(value))
        table.setSortingEnabled(True)
        widgets["warnings"].setText("Warnings: " + " ".join(warnings) if warnings else "")

    @staticmethod
    def _apk_entry_kind(name: str) -> str:
        if name.endswith(".dex"):
            return "DEX bytecode"
        if name.upper().startswith("META-INF/"):
            return "Signing-related entry"
        if name == "AndroidManifest.xml":
            return "Manifest"
        return "Archive member"
