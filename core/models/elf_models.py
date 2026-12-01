"""Data models for static ELF inspection."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True)
class ELFSectionInfo:
    """A section table entry with its file and virtual address ranges."""

    name: str
    section_type: str
    address: int
    offset: int
    size: int
    flags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ELFAnalysisResult:
    """Static metadata parsed from an ELF header and section table."""

    file_path: str
    file_size: int
    bitness: int
    byte_order: str
    elf_type: str
    machine: str
    entry_point: int
    sections: list[ELFSectionInfo]
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        result["sections"] = [section.to_dict() for section in self.sections]
        return result
