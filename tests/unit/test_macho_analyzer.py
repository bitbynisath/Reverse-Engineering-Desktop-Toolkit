"""Tests for thin Mach-O header and load command inspection."""

import struct

import pytest

from analyzers.macho_analyzer import parse_macho
from core.exceptions import AnalysisError, UnsupportedFormatError


def _macho64(command_id=0x1B, command_size=24):
    header = struct.pack("<IiiIIIII", 0xFEEDFACF, 0x01000007, 3, 2, 1, command_size, 0, 0)
    command = struct.pack("<II", command_id, command_size) + bytes(max(0, command_size - 8))
    return header + command


def test_parse_thin_macho64_header_and_load_command(tmp_path):
    path = tmp_path / "sample.dylib"
    path.write_bytes(_macho64())

    result = parse_macho(path)

    assert result.bitness == 64
    assert result.byte_order == "little-endian"
    assert result.cpu_type == "x86-64"
    assert result.file_type == "EXECUTE"
    assert result.load_commands[0].command == "LC_UUID"
    assert result.load_commands[0].size == 24


def test_fat_macho_is_reported_unsupported(tmp_path):
    path = tmp_path / "universal"
    path.write_bytes(b"\xca\xfe\xba\xbe" + bytes(32))
    with pytest.raises(UnsupportedFormatError):
        parse_macho(path)


def test_parse_big_endian_macho32(tmp_path):
    path = tmp_path / "big-endian-macho32"
    path.write_bytes(struct.pack(">IiiIIII", 0xFEEDFACE, 7, 3, 2, 0, 0, 0))

    result = parse_macho(path)

    assert result.bitness == 32
    assert result.byte_order == "big-endian"
    assert result.cpu_type == "x86"


def test_invalid_load_command_size_is_rejected(tmp_path):
    path = tmp_path / "bad-command"
    path.write_bytes(_macho64(command_size=4))
    with pytest.raises(AnalysisError):
        parse_macho(path)
