"""Tests for bounded ELF metadata parsing."""

import struct

import pytest

from analyzers.elf_analyzer import parse_elf
from core.exceptions import AnalysisError, UnsupportedFormatError


def make_elf64() -> bytes:
    ident = b"\x7fELF" + bytes([2, 1, 1]) + bytes(9)
    header = struct.pack("<HHIQQQIHHHHHH", 2, 62, 1, 0x400000, 0, 64, 0, 64, 56, 0, 64, 3, 2)
    names = b"\0.text\0.shstrtab\0"
    null_section = bytes(64)
    text_section = struct.pack("<IIQQQQIIQQ", 1, 1, 6, 0x400000, 256, 4, 0, 0, 16, 0)
    names_section = struct.pack("<IIQQQQIIQQ", 7, 3, 0, 0, 260, len(names), 0, 0, 1, 0)
    return ident + header + null_section + text_section + names_section + b"\x90\xc3\x90\xc3" + names


def test_parse_elf64_header_sections_and_json_shape(tmp_path):
    path = tmp_path / "sample.elf"
    path.write_bytes(make_elf64())

    result = parse_elf(path)

    assert result.bitness == 64
    assert result.byte_order == "little-endian"
    assert result.elf_type == "EXEC (executable)"
    assert result.machine == "AMD x86-64"
    assert result.entry_point == 0x400000
    assert result.sections[1].name == ".text"
    assert result.sections[1].flags == ["ALLOC", "EXECINSTR"]
    assert result.to_dict()["sections"][1]["offset"] == 256


def test_non_elf_is_reported_as_unsupported(tmp_path):
    path = tmp_path / "plain.bin"
    path.write_bytes(b"not ELF")
    with pytest.raises(UnsupportedFormatError):
        parse_elf(path)


def test_truncated_elf_header_is_rejected(tmp_path):
    path = tmp_path / "truncated.elf"
    path.write_bytes(b"\x7fELF" + bytes(12))
    with pytest.raises(AnalysisError):
        parse_elf(path)


def test_parse_big_endian_elf32(tmp_path):
    path = tmp_path / "arm32.elf"
    ident = b"\x7fELF" + bytes([1, 2, 1]) + bytes(9)
    header = struct.pack(">HHIIIIIHHHHHH", 2, 40, 1, 0x1000, 0, 0, 0, 52, 32, 0, 40, 0, 0)
    path.write_bytes(ident + header)

    result = parse_elf(path)

    assert result.bitness == 32
    assert result.byte_order == "big-endian"
    assert result.machine == "ARM"
    assert result.entry_point == 0x1000
