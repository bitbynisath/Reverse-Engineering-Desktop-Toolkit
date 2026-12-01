"""Read-only APK archive metadata inspection; archive members are never extracted."""

from __future__ import annotations

import logging
from pathlib import Path, PurePosixPath
import zipfile
import zlib
import xml.etree.ElementTree as ET

from core.exceptions import AnalysisError, UnsupportedFormatError
from core.models.advanced_models import APKAnalysisResult
from core.validators import validate_file_path

logger = logging.getLogger(__name__)

_MAX_ENTRIES = 100_000
_MAX_MANIFEST_BYTES = 4 * 1024 * 1024
_ANDROID_NS = "{http://schemas.android.com/apk/res/android}"


def parse_apk(file_path: str | Path) -> APKAnalysisResult:
    """Inspect APK ZIP entries and parse a small text XML manifest when available.

    Binary Android XML manifests are identified but not decoded. Signing entry names are
    reported as observations only; this function does not verify APK signatures.
    """
    path = validate_file_path(file_path)
    warnings: list[str] = []
    try:
        with zipfile.ZipFile(path, "r") as archive:
            infos = archive.infolist()
            total_entries = len(infos)
            if len(infos) > _MAX_ENTRIES:
                warnings.append(f"Archive entry count exceeds safety limit ({_MAX_ENTRIES}); extra entries omitted.")
                infos = infos[:_MAX_ENTRIES]
            names = [item.filename for item in infos]
            if not any(name == "AndroidManifest.xml" for name in names):
                warnings.append("AndroidManifest.xml is missing.")
            for name in names:
                member_path = PurePosixPath(name)
                if member_path.is_absolute() or ".." in member_path.parts or "\\" in name:
                    warnings.append("Archive contains path-like member names; no members were extracted.")
                    break

            manifest_kind = "missing"
            package_name = version_name = version_code = None
            manifest = next((item for item in infos if item.filename == "AndroidManifest.xml"), None)
            if manifest is not None:
                if manifest.file_size > _MAX_MANIFEST_BYTES:
                    manifest_kind = "too large to inspect"
                    warnings.append("AndroidManifest.xml exceeds the 4 MiB inspection limit.")
                else:
                    try:
                        with archive.open(manifest, "r") as member:
                            payload = member.read(_MAX_MANIFEST_BYTES + 1)
                        if len(payload) > _MAX_MANIFEST_BYTES:
                            manifest_kind = "too large to inspect"
                            warnings.append("AndroidManifest.xml decompressed beyond the inspection limit.")
                        elif payload.startswith(b"\x03\x00\x08\x00") or b"\x00" in payload[:64]:
                            manifest_kind = "binary Android XML (not decoded)"
                            warnings.append("Binary Android XML manifest is recognized but not decoded.")
                        else:
                            root = ET.fromstring(payload)
                            manifest_kind = "text XML"
                            package_name = root.attrib.get("package")
                            version_name = root.attrib.get(_ANDROID_NS + "versionName")
                            version_code = root.attrib.get(_ANDROID_NS + "versionCode")
                    except (ET.ParseError, UnicodeDecodeError, OSError, RuntimeError, EOFError, NotImplementedError, zipfile.BadZipFile, zlib.error) as exc:
                        manifest_kind = "unreadable XML"
                        warnings.append(f"Text manifest could not be parsed: {exc}")

            dex_files = [name for name in names if name.startswith("classes") and name.endswith(".dex")]
            signing_files = [
                name for name in names
                if name.upper().startswith("META-INF/") and name.upper().endswith((".RSA", ".DSA", ".EC"))
            ]
            if signing_files:
                warnings.append("Certificate-related archive entries were found; signature validity was not checked.")

            return APKAnalysisResult(
                file_path=str(path),
                file_size=path.stat().st_size,
                entry_count=total_entries,
                package_name=package_name,
                version_name=version_name,
                version_code=version_code,
                manifest_kind=manifest_kind,
                dex_files=dex_files,
                signing_files=signing_files,
                entries=names,
                warnings=warnings,
            )
    except (zipfile.BadZipFile, zipfile.LargeZipFile) as exc:
        raise UnsupportedFormatError(f"'{path.name}' is not a supported APK/ZIP archive: {exc}") from exc
    except (OSError, PermissionError) as exc:
        logger.warning("Could not read APK file %s: %s", path, exc)
        raise AnalysisError(f"Could not read APK file: {exc}") from exc
