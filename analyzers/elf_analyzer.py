"""Read-only ELF header and section table inspection."""

from __future__ import annotations

import logging
import struct
from pathlib import Path

from core.exceptions import AnalysisError, UnsupportedFormatError
from core.models.elf_models import ELFAnalysisResult, ELFSectionInfo
from core.validators import validate_file_path

logger = logging.getLogger(__name__)

_ELF_MAGIC = b"\x7fELF"
_MAX_SECTIONS = 65536
_MAX_SECTION_NAME_BYTES = 1024 * 1024
_TYPE_NAMES = {
    0: "NULL", 1: "PROGBITS", 2: "SYMTAB", 3: "STRTAB", 4: "RELA",
    5: "HASH", 6: "DYNAMIC", 7: "NOTE", 8: "NOBITS", 9: "REL",
    11: "DYNSYM", 14: "INIT_ARRAY", 15: "FINI_ARRAY", 17: "GROUP",
    18: "SYMTAB_SHNDX", 0x6FFFFFF6: "GNU_HASH", 0x6FFFFFFD: "GNU_VERDEF",
    0x6FFFFFFE: "GNU_VERNEED", 0x6FFFFFFF: "GNU_VERSYM",
}
_MACHINES = {
    3: "Intel 80386", 8: "MIPS", 20: "PowerPC", 21: "PowerPC64",
    40: "ARM",
}
_MACHINES.update({62: "AMD x86-64", 183: "AArch64", 243: "RISC-V"})
_ELF_TYPES = {0: "NONE", 1: "REL (relocatable)", 2: "EXEC (executable)", 3: "DYN (shared object / PIE)", 4: "CORE"}


def _read_at(file_obj, offset: int, size: int, file_size: int, what: str) -> bytes:
    """Read a structure only if its complete range is inside the file."""
    if offset < 0 or size < 0 or offset > file_size or size > file_size - offset:
        raise AnalysisError(f"ELF {what} lies outside the file bounds.")
    file_obj.seek(offset)
    data = file_obj.read(size)
    if len(data) != size:
        raise AnalysisError(f"ELF {what} is truncated.")
    return data


def _decode_name(table: bytes, index: int) -> str:
    if index < 0 or index >= len(table):
        return "<invalid-name-offset>"
    end = table.find(b"\0", index)
    if end < 0:
        end = len(table)
    return table[index:end].decode("utf-8", errors="replace")


def parse_elf(file_path: str | Path) -> ELFAnalysisResult:
    """Parse ELF identity, header metadata, and section names without loading the file whole.

    Extended section numbering and program headers are not yet decoded. Their presence is
    reported as a warning. Section and string-table reads are bounded and all offsets are
    checked against the file size before access.
    """
    path = validate_file_path(file_path)
    file_size = path.stat().st_size
    warnings: list[str] = []

    try:
        with path.open("rb") as file_obj:
            magic = _read_at(file_obj, 0, min(4, file_size), file_size, "signature")
            if magic != _ELF_MAGIC:
                raise UnsupportedFormatError(f"'{path.name}' does not have an ELF signature.")
            ident = _read_at(file_obj, 0, 16, file_size, "identification header")
            elf_class, encoding, ident_version = ident[4], ident[5], ident[6]
            if elf_class not in (1, 2):
                raise UnsupportedFormatError(f"Unsupported ELF class: {elf_class}.")
            if encoding not in (1, 2):
                raise UnsupportedFormatError(f"Unsupported ELF byte order: {encoding}.")
            if ident_version != 1:
                warnings.append(f"Unexpected ELF identification version: {ident_version}.")

            bitness = 32 if elf_class == 1 else 64
            endian = "<" if encoding == 1 else ">"
            header_format = endian + ("HHIIIIIHHHHHH" if bitness == 32 else "HHIQQQIHHHHHH")
            header_struct = struct.Struct(header_format)
            header_data = _read_at(file_obj, 16, header_struct.size, file_size, "file header")
            (
                type_value, machine_value, _version, entry, _phoff, shoff, _flags,
                _ehsize, _phentsize, _phnum, shentsize, shnum, shstrndx,
            ) = header_struct.unpack(header_data)

            section_format = endian + ("IIIIIIIIII" if bitness == 32 else "IIQQQQIIQQ")
            section_struct = struct.Struct(section_format)
            sections: list[ELFSectionInfo] = []
            if shnum == 0 and shoff:
                warnings.append("Extended section numbering is not supported; section table omitted.")
            elif shnum:
                if shentsize < section_struct.size:
                    raise AnalysisError("ELF section entry size is smaller than the supported structure.")
                if shnum > _MAX_SECTIONS:
                    warnings.append(f"Section count exceeds safety limit ({_MAX_SECTIONS}); remaining entries omitted.")
                    count = _MAX_SECTIONS
                else:
                    count = shnum
                if count > (file_size - min(shoff, file_size)) // shentsize:
                    raise AnalysisError("ELF section table extends beyond the file bounds.")

                raw_sections = []
                for index in range(count):
                    raw = _read_at(file_obj, shoff + index * shentsize, section_struct.size, file_size, "section header")
                    raw_sections.append(section_struct.unpack(raw))

                names = b""
                if shstrndx < len(raw_sections):
                    name_header = raw_sections[shstrndx]
                    name_offset, name_size = name_header[4], name_header[5]
                    read_size = min(name_size, _MAX_SECTION_NAME_BYTES)
                    names = _read_at(file_obj, name_offset, read_size, file_size, "section-name string table")
                    if read_size < name_size:
                        warnings.append("Section-name string table exceeded the 1 MiB read limit; some names may be truncated.")
                elif shstrndx != 0:
                    warnings.append("Section-name table index is invalid; section names may be unavailable.")

                for header in raw_sections:
                    name_index, section_type, flags, address, offset, size = header[:6]
                    section_flags = []
                    if flags & 0x1:
                        section_flags.append("WRITE")
                    if flags & 0x2:
                        section_flags.append("ALLOC")
                    if flags & 0x4:
                        section_flags.append("EXECINSTR")
                    sections.append(ELFSectionInfo(
                        name=_decode_name(names, name_index),
                        section_type=_TYPE_NAMES.get(section_type, f"0x{section_type:x}"),
                        address=address,
                        offset=offset,
                        size=size,
                        flags=section_flags,
                    ))

            if shnum and shstrndx == 0:
                warnings.append("ELF has no section-name string table.")
    except (OSError, PermissionError) as exc:
        logger.warning("Could not read ELF file %s: %s", path, exc)
        raise AnalysisError(f"Could not read ELF file: {exc}") from exc

    machine = _MACHINES.get(machine_value, f"Unknown machine ({machine_value})")
    return ELFAnalysisResult(
        file_path=str(path),
        file_size=file_size,
        bitness=bitness,
        byte_order="little-endian" if encoding == 1 else "big-endian",
        elf_type=_ELF_TYPES.get(type_value, f"Unknown ELF type ({type_value})"),
        machine=machine,
        entry_point=entry,
        sections=sections,
        warnings=warnings,
    )
