"""Generic worker for potentially long Phase 8 analysis operations."""

from __future__ import annotations

from collections.abc import Callable
import logging
from typing import Any

from PySide6.QtCore import QThread, Signal

logger = logging.getLogger(__name__)


class AdvancedAnalysisWorker(QThread):
    """Run one pure analysis callable outside the GUI thread."""

    result_ready = Signal(object)
    error = Signal(str)

    def __init__(self, operation: Callable[[], Any], parent=None) -> None:
        super().__init__(parent)
        self._operation = operation

    def run(self) -> None:
        try:
            self.result_ready.emit(self._operation())
        except Exception as exc:
            logger.exception("Advanced analysis worker failed")
            self.error.emit(str(exc))
