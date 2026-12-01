"""Data models for advanced static file format inspection."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True)
class APKAnalysisResult:
    """Metadata and ZIP entry summary from an Android APK archive."""

    file_path: str
    file_size: int
    entry_count: int
    package_name: str | None
    version_name: str | None
    version_code: str | None
    manifest_kind: str
    dex_files: list[str]
    signing_files: list[str]
    entries: list[str]
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class MachOLoadCommand:
    """A validated Mach-O load command header."""

    command: str
    command_hex: str
    size: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class MachOAnalysisResult:
    """Metadata from a thin Mach-O header and its load commands."""

    file_path: str
    file_size: int
    bitness: int
    byte_order: str
    cpu_type: str
    file_type: str
    flags: int
    load_commands: list[MachOLoadCommand]
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        result["load_commands"] = [command.to_dict() for command in self.load_commands]
        return result


@dataclass(frozen=True)
class EntropyBlock:
    """Shannon entropy for one byte range."""

    offset: int
    size: int
    entropy: float


@dataclass(frozen=True)
class EntropyAnalysisResult:
    """Streaming whole-file and block entropy results."""

    file_path: str
    file_size: int
    bytes_processed: int
    overall_entropy: float
    blocks: list[EntropyBlock]
    truncated: bool = False
    warnings: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class DifferenceRange:
    """Half-open byte range containing differences between two files."""

    start: int
    end: int


@dataclass(frozen=True)
class BinaryComparisonResult:
    """Streaming binary comparison summary."""

    left_path: str
    right_path: str
    left_size: int
    right_size: int
    differing_byte_count: int
    ranges: list[DifferenceRange]
    truncated_ranges: bool = False


@dataclass(frozen=True)
class YaraMatch:
    """A matched YARA rule and its tags/meta summary."""

    rule: str
    tags: list[str]
    meta: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class YaraScanResult:
    """YARA scan matches with the ruleset and scanned file paths."""

    file_path: str
    rules_path: str
    matches: list[YaraMatch]
    warnings: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class ControlFlowEdge:
    """A direct static edge between basic block start addresses."""

    source: int
    target: int
    kind: str


@dataclass(frozen=True)
class ControlFlowResult:
    """Basic block starts and direct edges inferred from x86/x64 instructions."""

    mode: str
    instruction_count: int
    block_starts: list[int]
    edges: list[ControlFlowEdge]
    warnings: list[str] = field(default_factory=list)
