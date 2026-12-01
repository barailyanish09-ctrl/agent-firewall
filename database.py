"""SQLite persistence layer for prompt-injection firewall scan logs."""

from __future__ import annotations

from contextlib import closing
from datetime import datetime, timezone
import os
from pathlib import Path
import sqlite3
from typing import Any

DEFAULT_DB_PATH = Path(__file__).resolve().parent / "firewall.db"
MAX_SNIPPET_LENGTH = 500


def resolve_db_path(db_path: str | Path | None = None) -> Path:
    """Resolve database file path from explicit argument or FIREWALL_DB_PATH."""
    if db_path is not None:
        return Path(db_path)
    env_path = os.getenv("FIREWALL_DB_PATH")
    return Path(env_path) if env_path else DEFAULT_DB_PATH


def _connect(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), timeout=5.0)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: str | Path | None = None) -> None:
    """Create the scan_logs table and indexes if they do not exist."""
    path = resolve_db_path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(_connect(path)) as conn:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scan_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                source TEXT NOT NULL DEFAULT 'tool_output',
                input_snippet TEXT NOT NULL,
                risk_score REAL NOT NULL,
                verdict TEXT NOT NULL,
                matched_rule TEXT NOT NULL,
                latency_ms REAL NOT NULL
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_scan_logs_verdict ON scan_logs (verdict)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_scan_logs_timestamp ON scan_logs (timestamp DESC)"
        )
        conn.commit()


def log_scan(
    input_text: str,
    risk_score: float,
    verdict: str,
    matched_rule: str,
    latency_ms: float,
    source: str = "tool_output",
    db_path: str | Path | None = None,
) -> int:
    """Insert a scan record and return its row ID."""
    path = resolve_db_path(db_path)
    timestamp = datetime.now(timezone.utc).isoformat()
    snippet = input_text[:MAX_SNIPPET_LENGTH]

    with closing(_connect(path)) as conn:
        cursor = conn.execute(
            """
            INSERT INTO scan_logs (
                timestamp, source, input_snippet, risk_score, verdict, matched_rule, latency_ms
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (timestamp, source, snippet, risk_score, verdict, matched_rule, latency_ms),
        )
        conn.commit()
        return int(cursor.lastrowid)


def get_logs_and_stats(
    limit: int = 50,
    verdict: str | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Return aggregate scan metrics and recent log entries."""
    path = resolve_db_path(db_path)
    with closing(_connect(path)) as conn:
        stats_row = conn.execute(
            """
            SELECT
                COUNT(*) AS total_scans,
                COALESCE(SUM(CASE WHEN verdict = 'BLOCKED' THEN 1 ELSE 0 END), 0) AS blocked_count,
                COALESCE(SUM(CASE WHEN verdict = 'FLAGGED' THEN 1 ELSE 0 END), 0) AS flagged_count,
                COALESCE(SUM(CASE WHEN verdict = 'SAFE' THEN 1 ELSE 0 END), 0) AS safe_count,
                COALESCE(ROUND(AVG(latency_ms), 3), 0.0) AS avg_latency_ms,
                COALESCE(MAX(risk_score), 0.0) AS max_risk_score
            FROM scan_logs
            """
        ).fetchone()

        if verdict is not None:
            rows = conn.execute(
                """
                SELECT id, timestamp, source, input_snippet, risk_score, verdict, matched_rule, latency_ms
                FROM scan_logs
                WHERE verdict = ?
                ORDER BY id DESC
                LIMIT ?
                """,
                (verdict, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT id, timestamp, source, input_snippet, risk_score, verdict, matched_rule, latency_ms
                FROM scan_logs
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()

    return {
        "stats": dict(stats_row) if stats_row is not None else {
            "total_scans": 0,
            "blocked_count": 0,
            "flagged_count": 0,
            "safe_count": 0,
            "avg_latency_ms": 0.0,
            "max_risk_score": 0.0,
        },
        "logs": [dict(row) for row in rows],
    }
