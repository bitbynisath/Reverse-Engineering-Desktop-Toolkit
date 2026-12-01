"""Tests for entropy, streaming comparison, and basic control-flow analysis."""

import sys
from types import ModuleType, SimpleNamespace

import pytest

from analyzers.comparison_analyzer import compare_files
from analyzers.control_flow_analyzer import build_control_flow
from analyzers.entropy_analyzer import analyze_entropy
from analyzers.yara_analyzer import scan_yara
from core.exceptions import ConfigurationError, ValidationError


def test_entropy_calculation_and_max_scan_limit(tmp_path):
    path = tmp_path / "bytes.bin"
    path.write_bytes(bytes(range(256)) * 4)

    result = analyze_entropy(path, block_size=256, max_bytes=512)

    assert result.overall_entropy == 8.0
    assert len(result.blocks) == 2
    assert result.truncated is True
    assert result.bytes_processed == 512


def test_entropy_rejects_invalid_block_size(tmp_path):
    path = tmp_path / "small.bin"
    path.write_bytes(b"test")
    with pytest.raises(ValidationError):
        analyze_entropy(path, block_size=32)


def test_streaming_comparison_coalesces_ranges_across_chunks(tmp_path):
    left = tmp_path / "left.bin"
    right = tmp_path / "right.bin"
    left.write_bytes(b"abcdefgh")
    right.write_bytes(b"abXXefg!")

    result = compare_files(left, right, chunk_size=3)

    assert result.differing_byte_count == 3
    assert [(item.start, item.end) for item in result.ranges] == [(2, 4), (7, 8)]


def test_comparison_counts_trailing_bytes(tmp_path):
    left = tmp_path / "short.bin"
    right = tmp_path / "long.bin"
    left.write_bytes(b"abc")
    right.write_bytes(b"abcXY")

    result = compare_files(left, right)

    assert result.differing_byte_count == 2
    assert [(item.start, item.end) for item in result.ranges] == [(3, 5)]


def test_control_flow_finds_direct_branch_and_fallthrough_edges():
    result = build_control_flow(b"\x75\x01\x90\xc3", base_address=0x1000, mode="64-bit")

    assert result.block_starts == [0x1000, 0x1002, 0x1003]
    assert {(edge.source, edge.target, edge.kind) for edge in result.edges} == {
        (0x1000, 0x1002, "fallthrough"),
        (0x1000, 0x1003, "branch"),
        (0x1002, 0x1003, "fallthrough"),
    }


def test_control_flow_rejects_oversized_input():
    with pytest.raises(ValidationError):
        build_control_flow(bytes(1024 * 1024 + 1))


def test_yara_scan_is_optional_and_enforces_file_size_limit(tmp_path):
    target = tmp_path / "target.bin"
    rules = tmp_path / "rules.yar"
    target.write_bytes(b"unique-yara-token")
    rules.write_text('rule test_rule { strings: $a = "unique-yara-token" condition: $a }', encoding="utf-8")

    with pytest.raises(ValidationError):
        scan_yara(target, rules, max_file_size=1)

    try:
        import yara  # noqa: F401
    except ImportError:
        with pytest.raises(ConfigurationError):
            scan_yara(target, rules)
    else:
        result = scan_yara(target, rules)
        assert [match.rule for match in result.matches] == ["test_rule"]


def test_yara_scan_uses_file_timeout_and_summarizes_matches(tmp_path, monkeypatch):
    target = tmp_path / "target.bin"
    rules_path = tmp_path / "rules.yar"
    target.write_bytes(b"test")
    rules_path.write_text("rule test {}", encoding="utf-8")
    calls = {}

    class FakeRules:
        def match(self, **kwargs):
            calls["match"] = kwargs
            return [SimpleNamespace(rule="sample_rule", tags=["demo"], meta={"severity": "low"})]

    fake_yara = ModuleType("yara")
    fake_yara.compile = lambda **kwargs: (calls.update({"compile": kwargs}) or FakeRules())
    monkeypatch.setitem(sys.modules, "yara", fake_yara)

    result = scan_yara(target, rules_path, timeout_seconds=7)

    assert calls["compile"]["filepath"] == str(rules_path)
    assert calls["compile"]["includes"] is False
    assert calls["match"]["filepath"] == str(target)
    assert calls["match"]["timeout"] == 7
    assert result.matches[0].rule == "sample_rule"
    assert result.matches[0].meta["severity"] == "low"
