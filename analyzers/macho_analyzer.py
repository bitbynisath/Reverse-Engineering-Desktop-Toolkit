"""Bounded parser for thin Mach-O headers and load command headers."""

from __future__ import annotations

import logging
from pathlib import Path
import struct

from core.exceptions import AnalysisError, UnsupportedFormatError
from core.models.advanced_models import MachOAnalysisResult, MachOLoadCommand
from core.validators import validate_file_path

logger = logging.getLogger(__name__)

_MAGIC = {
    b"\xce\xfa\xed\xfe": ("<", 32),
    b"\xfe\xed\xfa\xce": (">", 32),
    b"\xcf\xfa\xed\xfe": ("<", 64),
    b"\xfe\xed\xfa\xcf": (">", 64),
}
_MAX_LOAD_COMMANDS = 65536
_CPU_TYPES = {
    7: "x86", 12: "ARM", 18: "PowerPC",
    0x01000007: "x86-64", 0x0100000C: "ARM64", 0x01000012: "PowerPC64",
}
_FILE_TYPES = {
    1: "OBJECT", 2: "EXECUTE", 3: "FVMLIB", 4: "CORE", 5: "PRELOAD",
    6: "DYLIB", 7: "DYLINKER", 8: "BUNDLE", 9: "DYLIB_STUB",
    10: "DSYM", 11: "KEXT_BUNDLE",
}
_COMMANDS = {
    0x1: "LC_SEGMENT", 0x2: "LC_SYMTAB", 0x5: "LC_UNIXTHREAD",
    0xB: "LC_DYSYMTAB", 0xC: "LC_LOAD_DYLIB", 0xD: "LC_ID_DYLIB",
    0xE: "LC_LOAD_DYLINKER", 0x19: "LC_SEGMENT_64", 0x1B: "LC_UUID",
    0x1D: "LC_CODE_SIGNATURE", 0x22: "LC_DYLD_INFO",
    0x80000022: "LC_DYLD_INFO_ONLY", 0x24: "LC_VERSION_MIN_MACOSX",
    0x25: "LC_VERSION_MIN_IPHONEOS", 0x28: "LC_MAIN", 0x2A: "LC_SOURCE_VERSION",
    0x32: "LC_BUILD_VERSION", 0x8000001C: "LC_RPATH", 0x80000018: "LC_LOAD_WEAK_DYLIB",
}


def parse_macho(file_path: str | Path) -> MachOAnalysisResult:
    """Inspect a thin Mach-O header and validated load command boundaries.

    Universal/fat binaries are currently reported as unsupported. Segment contents and
    load-command payloads are not interpreted beyond each command's id and declared size.
    """
    path = validate_file_path(file_path)
    file_size = path.stat().st_size
    warnings: list[str] = []
    try:
        with path.open("rb") as file_obj:
            if file_size < 4:
                raise AnalysisError("Mach-O file is too short to contain a magic value.")
            magic = file_obj.read(4)
            if magic in (b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca", b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca"):
                raise UnsupportedFormatError("Universal/fat Mach-O binaries are not supported yet.")
            format_info = _MAGIC.get(magic)
            if format_info is None:
                raise UnsupportedFormatError(f"'{path.name}' does not have a supported thin Mach-O signature.")
            endian, bitness = format_info
            header_format = endian + ("IiiIIII" if bitness == 32 else "IiiIIIII")
            header_struct = struct.Struct(header_format)
            if file_size < header_struct.size:
                raise AnalysisError("Mach-O header is truncated.")
            values = header_struct.unpack(magic + file_obj.read(header_struct.size - 4))
            (_magic, cpu_value, _subtype, filetype_value, command_count, command_bytes, flags, *_) = values
            command_start = 4 + header_struct.size - 4
            command_end = command_start + command_bytes
            if command_end > file_size:
                raise AnalysisError("Mach-O load command range extends beyond the file.")
            if command_count > _MAX_LOAD_COMMANDS:
                warnings.append(f"Load command count exceeds safety limit ({_MAX_LOAD_COMMANDS}); remaining commands omitted.")
                count = _MAX_LOAD_COMMANDS
            else:
                count = command_count
            commands: list[MachOLoadCommand] = []
            cursor = command_start
            for _index in range(count):
                if cursor + 8 > command_end:
                    raise AnalysisError("Mach-O load command header exceeds the declared command area.")
                file_obj.seek(cursor)
                command_id, command_size = struct.unpack(endian + "II", file_obj.read(8))
                if command_size < 8 or cursor + command_size > command_end:
                    raise AnalysisError("Mach-O load command has an invalid size.")
                commands.append(MachOLoadCommand(
                    command=_COMMANDS.get(command_id, f"LC_UNKNOWN_{command_id & 0x7fffffff}"),
                    command_hex=f"0x{command_id:08x}",
                    size=command_size,
                ))
                cursor += command_size
            if cursor < command_end:
                warnings.append("Unparsed bytes remain in the declared load command area.")
    except (OSError, PermissionError) as exc:
        logger.warning("Could not read Mach-O file %s: %s", path, exc)
        raise AnalysisError(f"Could not read Mach-O file: {exc}") from exc

    return MachOAnalysisResult(
        file_path=str(path),
        file_size=file_size,
        bitness=bitness,
        byte_order="little-endian" if endian == "<" else "big-endian",
        cpu_type=_CPU_TYPES.get(cpu_value, f"Unknown CPU ({cpu_value})"),
        file_type=_FILE_TYPES.get(filetype_value, f"Unknown file type ({filetype_value})"),
        flags=flags,
        load_commands=commands,
        warnings=warnings,
    )
