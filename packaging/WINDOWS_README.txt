PyRE Studio for Windows

1. Extract the complete PyRE-Studio folder to a location you can write to.
2. Run PyRE-Studio.exe.

PyRE Studio analyzes files statically. The application does not execute analyzed files.
Analysis history and generated reports are stored in your user profile under .pyre-studio.

PDF reports and YARA scanning are available only when their optional dependencies are
included in the build. The official release build includes PDF support. YARA may be
omitted when no compatible yara-python wheel is available for the build Python version.

Do not move PyRE-Studio.exe out of its extracted folder; the other bundled files are
required to run the application.
