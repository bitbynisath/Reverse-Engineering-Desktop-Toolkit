"""SQLite schema initialization."""

from __future__ import annotations

import sqlite3


def initialize_schema(connection: sqlite3.Connection) -> None:
    """Create the current history schema without overwriting existing records."""
    connection.executescript(
        """
        CREATE TABLE IF NOT EXISTS analysis_sessions (
            session_id TEXT PRIMARY KEY,
            file_name TEXT NOT NULL,
            file_path TEXT NOT NULL,
            file_size INTEGER NOT NULL CHECK (file_size >= 0),
            md5 TEXT NOT NULL,
            sha1 TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            sha512 TEXT NOT NULL,
            detected_file_type TEXT NOT NULL,
            analyzed_at TEXT NOT NULL,
            status TEXT NOT NULL,
            result_json TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_analysis_sessions_analyzed_at
            ON analysis_sessions(analyzed_at DESC);
        CREATE INDEX IF NOT EXISTS idx_analysis_sessions_sha256
            ON analysis_sessions(sha256);
        CREATE TABLE IF NOT EXISTS generated_reports (
            report_id TEXT PRIMARY KEY,
            session_id TEXT NOT NULL REFERENCES analysis_sessions(session_id) ON DELETE CASCADE,
            format TEXT NOT NULL,
            path TEXT NOT NULL,
            generated_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_generated_reports_session
            ON generated_reports(session_id);
        PRAGMA user_version = 1;
        """
    )
