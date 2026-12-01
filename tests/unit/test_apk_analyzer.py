"""Tests for APK ZIP metadata inspection without extraction."""

import zipfile

import pytest

from analyzers.apk_analyzer import parse_apk
from core.exceptions import UnsupportedFormatError


def test_parse_apk_manifest_dex_signing_and_path_warning(tmp_path):
    path = tmp_path / "sample.apk"
    manifest = b'''<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="example.app" android:versionName="1.2" android:versionCode="12" />'''
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("AndroidManifest.xml", manifest)
        archive.writestr("classes.dex", b"dex\n035\0")
        archive.writestr("META-INF/CERT.RSA", b"not validated")
        archive.writestr("../outside.txt", b"kept in archive")

    result = parse_apk(path)

    assert result.package_name == "example.app"
    assert result.version_name == "1.2"
    assert result.version_code == "12"
    assert result.manifest_kind == "text XML"
    assert result.dex_files == ["classes.dex"]
    assert result.signing_files == ["META-INF/CERT.RSA"]
    assert any("no members were extracted" in warning for warning in result.warnings)
    assert result.to_dict()["entry_count"] == 4


def test_binary_manifest_is_reported_without_decoding(tmp_path):
    path = tmp_path / "binary-manifest.apk"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00" + bytes(12))

    result = parse_apk(path)
    assert result.manifest_kind == "binary Android XML (not decoded)"
    assert result.package_name is None


def test_non_zip_apk_is_reported_as_unsupported(tmp_path):
    path = tmp_path / "invalid.apk"
    path.write_bytes(b"not a zip")
    with pytest.raises(UnsupportedFormatError):
        parse_apk(path)
