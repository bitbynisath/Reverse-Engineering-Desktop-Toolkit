"""Optional YARA rule scanning, isolated from the core application imports."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

from core.exceptions import AnalysisError, ConfigurationError, ValidationError
from core.models.advanced_models import YaraMatch, YaraScanResult
from core.validators import validate_file_path

logger = logging.getLogger(__name__)
_DEFAULT_MAX_FILE_SIZE = 512 * 1024 * 1024


def _safe_meta(meta: dict[str, Any]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in meta.items():
        if isinstance(value, (str, int, float, bool)) or value is None:
            result[str(key)] = value
        elif isinstance(value, (list, tuple)):
            result[str(key)] = [item if isinstance(item, (str, int, float, bool)) else str(item) for item in value]
        else:
            result[str(key)] = str(value)
    return result


def scan_yara(
    file_path: str | Path,
    rules_path: str | Path,
    max_file_size: int = _DEFAULT_MAX_FILE_SIZE,
    timeout_seconds: int = 15,
) -> YaraScanResult:
    """Scan one file with a user-provided YARA rules file, with size and time limits."""
    if max_file_size <= 0 or timeout_seconds <= 0:
        raise ValidationError("YARA size and timeout limits must be positive.")
    path = validate_file_path(file_path)
    rule_file = validate_file_path(rules_path)
    if path.stat().st_size > max_file_size:
        raise ValidationError(f"File exceeds the YARA scan limit of {max_file_size:,} bytes.")
    try:
        import yara
    except ImportError as exc:
        raise ConfigurationError("YARA scanning requires yara-python. Install the optional Phase 8 dependency.") from exc

    try:
        rules = yara.compile(filepath=str(rule_file), includes=False)
        raw_matches = rules.match(filepath=str(path), timeout=timeout_seconds)
    except Exception as exc:
        logger.warning("YARA scan failed for %s with rules %s: %s", path, rule_file, exc)
        raise AnalysisError(f"YARA scan failed: {exc}") from exc

    matches = [
        YaraMatch(
            rule=str(match.rule),
            tags=[str(tag) for tag in getattr(match, "tags", ())],
            meta=_safe_meta(getattr(match, "meta", {})),
        )
        for match in raw_matches
    ]
    return YaraScanResult(
        file_path=str(path), rules_path=str(rule_file), matches=matches,
        warnings=["YARA matches are rule observations, not a malware verdict."],
    )
