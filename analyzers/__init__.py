"""Binary format analyzers package."""

from analyzers.elf_analyzer import parse_elf
from analyzers.apk_analyzer import parse_apk
from analyzers.macho_analyzer import parse_macho
from analyzers.entropy_analyzer import analyze_entropy
from analyzers.comparison_analyzer import compare_files
from analyzers.yara_analyzer import scan_yara
from analyzers.control_flow_analyzer import build_control_flow
from analyzers.disasm_analyzer import (
    disassemble_bytes,
    disassemble_pe_section,
    list_disassemblable_sections,
)
from analyzers.pe_analyzer import parse_pe
from analyzers.python_analyzer import (
    analyze_python_file,
    format_disassembly_listing,
    parse_pyc,
    parse_pyc_header,
    parse_python_source,
)

__all__ = [
    "parse_elf",
    "parse_apk",
    "parse_macho",
    "analyze_entropy",
    "compare_files",
    "scan_yara",
    "build_control_flow",
    "parse_pe",
    "disassemble_bytes",
    "disassemble_pe_section",
    "list_disassemblable_sections",
    "analyze_python_file",
    "parse_pyc",
    "parse_python_source",
    "parse_pyc_header",
    "format_disassembly_listing",
]
