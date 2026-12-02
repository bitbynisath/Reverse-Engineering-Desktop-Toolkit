# Windows Release Build

The release build is a Windows x64 one-folder application produced by PyInstaller. The folder contains `PyRE-Studio.exe` and its Qt/Python runtime files; users extract the versioned ZIP and launch the executable from that folder.

## Build locally

Use Python 3.12 on Windows for the official build configuration. From the repository root in PowerShell:

```powershell
python -m pip install -e ".[analysis,reports,release,dev]"
python -m pytest -q
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build_windows.ps1
```

The build script checks required modules, gathers the theme files and analysis/report dependencies, verifies the executable starts, and writes `dist/PyRE-Studio-<version>-windows-x64.zip`. Pass `-SkipSmokeTest` only when running in a build environment where launching GUI applications is not possible.

## Continuous integration

The Windows workflow runs on manual dispatch and version tags (`v*`). It installs dependencies, runs the full test suite, creates and smoke-checks the bundle, then uploads the ZIP as a workflow artifact. Publishing a GitHub Release remains a separate maintainer action.

The build bundles optional PDF support. YARA is only bundled when `yara-python` is available in the build environment; its availability varies by Python version. PyInstaller builds are platform-specific, so create the Windows artifact on Windows.
