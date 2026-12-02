# Reports and Analysis History

PyRE Studio keeps analysis history in a SQLite database under the current user's `.pyre-studio` data directory. The database is created the first time history storage is accessed. Analysis sessions contain the file name and path, size, hashes, detected signature, timestamp, status, and warnings. They do not contain the analyzed file or the file analyzer's byte previews. The recorded path can identify where the original file is stored on the computer.

Use **Analysis History** to search by file name, path, hash, detected type, timestamp, or status; double-click a row to inspect its saved results. Deleting a history record removes its database row and any tracked report artifacts inside PyRE Studio's managed report folder. It never removes the analyzed file, and report references outside that managed folder are left untouched.

Use **Analysis Reports** to select a saved session and generate JSON, CSV, or HTML. PDF is available when the optional ReportLab package is installed:

```powershell
python -m pip install -e ".[reports]"
```

Generated files are stored in `.pyre-studio/reports/<session-id>/`. HTML reports escape metadata before rendering, and CSV reports guard values that spreadsheet programs might interpret as formulas. Reports label file facts as observations and extension/signature interpretation as heuristic; they do not claim to determine whether a file is safe or malicious. Report contents omit byte previews and analyzed file contents.
