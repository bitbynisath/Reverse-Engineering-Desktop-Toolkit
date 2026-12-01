"""Integration coverage for the active ELF inspector screen."""

import struct
import zipfile

from ui.pages.advanced_analysis_page import AdvancedAnalysisPage


def _minimal_elf64() -> bytes:
    ident = b"\x7fELF" + bytes([2, 1, 1]) + bytes(9)
    header = struct.pack("<HHIQQQIHHHHHH", 2, 62, 1, 0x400000, 0, 64, 0, 64, 56, 0, 64, 3, 2)
    names = b"\0.text\0.shstrtab\0"
    section_null = bytes(64)
    section_text = struct.pack("<IIQQQQIIQQ", 1, 1, 6, 0x400000, 256, 4, 0, 0, 16, 0)
    section_names = struct.pack("<IIQQQQIIQQ", 7, 3, 0, 0, 260, len(names), 0, 0, 1, 0)
    return ident + header + section_null + section_text + section_names + b"\x90\xc3\x90\xc3" + names


def test_elf_inspector_populates_summary_and_sections(qapp, tmp_path):
    path = tmp_path / "sample.elf"
    path.write_bytes(_minimal_elf64())
    page = AdvancedAnalysisPage()
    page._file_path = path

    page._analyze()

    assert "ELF64" in page.summary.text()
    assert page.sections_table.rowCount() == 3
    names = {
        page.sections_table.item(row, 0).text()
        for row in range(page.sections_table.rowCount())
    }
    assert ".text" in names


def test_apk_inspector_populates_manifest_summary(qapp, tmp_path):
    path = tmp_path / "sample.apk"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("AndroidManifest.xml", b'<manifest package="test.apk" />')
        archive.writestr("classes.dex", b"dex\n035\0")
    page = AdvancedAnalysisPage()
    page._format_paths["apk"] = path

    page._analyze_format("apk")

    assert "test.apk" in page.apk_widgets["summary"].text()
    assert page.apk_widgets["table"].rowCount() == 2


def test_macho_inspector_populates_load_commands(qapp, tmp_path):
    path = tmp_path / "sample.dylib"
    header = struct.pack("<IiiIIIII", 0xFEEDFACF, 0x01000007, 3, 2, 1, 24, 0, 0)
    path.write_bytes(header + struct.pack("<II", 0x1B, 24) + bytes(16))
    page = AdvancedAnalysisPage()
    page._format_paths["macho"] = path

    page._analyze_format("macho")

    assert "x86-64" in page.macho_widgets["summary"].text()
    assert page.macho_widgets["table"].item(0, 0).text() == "LC_UUID"


def test_entropy_and_comparison_tools_show_results(qapp, qtbot, tmp_path):
    entropy_file = tmp_path / "entropy.bin"
    entropy_file.write_bytes(bytes(range(256)))
    left = tmp_path / "left.bin"
    right = tmp_path / "right.bin"
    left.write_bytes(b"abcd")
    right.write_bytes(b"abXd")
    page = AdvancedAnalysisPage()
    page._tool_paths["entropy"] = entropy_file
    page._tool_paths["compare_left"] = left
    page._tool_paths["compare_right"] = right

    page._run_tool("entropy")
    qtbot.waitUntil(lambda: "Overall entropy: 8.0000" in page.entropy_widgets["summary"].text())
    page._run_tool("compare")
    qtbot.waitUntil(lambda: page.compare_table.rowCount() == 1)

    assert "Overall entropy: 8.0000" in page.entropy_widgets["summary"].text()
    assert page.compare_table.rowCount() == 1
    assert page.compare_summary.text().startswith("1 differing byte")


def test_control_flow_tool_shows_inferred_edges(qapp, qtbot, tmp_path):
    path = tmp_path / "code.bin"
    path.write_bytes(b"\x75\x01\x90\xc3")
    page = AdvancedAnalysisPage()
    page._tool_paths["cfg"] = path

    page._run_tool("cfg")
    qtbot.waitUntil(lambda: page._tool_widgets["cfg"]["table"].rowCount() == 3)

    assert "3 basic block starts" in page._tool_widgets["cfg"]["summary"].text()
    assert page._tool_widgets["cfg"]["table"].rowCount() == 3
    assert len(page.cfg_graph_scene.items()) > 0
