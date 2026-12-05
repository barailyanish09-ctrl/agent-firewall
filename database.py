"""Privacy-preserving SQLite repository for prompt-injection firewall logs."""

from __future__ import annotations

from contextlib import closing
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
from typing import Any

DEFAULT_DB_PATH = Path(__file__).resolve().parent / "firewall.db"
DEFAULT_PREVIEW_CHARS = 160

_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bBearer\s+[A-Za-z0-9._\-]{8,}", re.IGNORECASE), "Bearer [REDACTED_TOKEN]"),
    (re.compile(r"\b(?:sk|pk|rk)-[A-Za-z0-9_\-]{12,}"), "[REDACTED_KEY]"),
    (
        re.compile(
            r"(\b(?:api_?key|secret|token|password|passwd|auth)\s*[=:]\s*)([^\s,;\"'&)]+)",
            re.IGNORECASE,
        ),
        r"\1[REDACTED]",
    ),
)
_WS_RE = re.compile(r"\s+")


def resolve_db_path(db_path: str | Path | None = None) -> Path:
    """Resolve database file path from explicit argument or FIREWALL_DB_PATH."""
    if db_path is not None:
        return Path(db_path)
    env_path = os.getenv("FIREWALL_DB_PATH")
    return Path(env_path) if env_path else DEFAULT_DB_PATH


def compute_content_hash(raw_text: str) -> str:
    """Return a deterministic SHA-256 hex digest without storing raw plaintext."""
    return hashlib.sha256(raw_text.encode("utf-8", errors="replace")).hexdigest()


def build_privacy_preview(
    raw_text: str,
    sanitized_text: str | None = None,
    verdict: str = "SAFE",
    max_len: int = DEFAULT_PREVIEW_CHARS,
) -> str:
    """Create a redacted, truncated preview suitable for audit storage."""
    source_text = sanitized_text if (sanitized_text is not None and verdict != "SAFE") else raw_text
    masked = source_text
    for pattern, replacement in _SECRET_PATTERNS:
        masked = pattern.sub(replacement, masked)
    collapsed = _WS_RE.sub(" ", masked).strip()
    if len(collapsed) <= max_len:
        return collapsed
    return collapsed[: max(0, max_len - 3)].rstrip() + "..."


class ScanRepository:
    """Repository abstraction over SQLite (structured for future PostgreSQL migration)."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        self._explicit_path = db_path

    @property
    def db_path(self) -> Path:
        return resolve_db_path(self._explicit_path)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=5.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=5000;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def init(self) -> None:
        """Create/migrate scan_logs table with WAL mode, constraints, and indexes."""
        path = self.db_path
        path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as conn:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scan_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    source TEXT NOT NULL DEFAULT 'tool_output',
                    input_snippet TEXT NOT NULL,
                    content_hash TEXT NOT NULL DEFAULT '',
                    content_length INTEGER NOT NULL DEFAULT 0 CHECK (content_length >= 0),
                    risk_score REAL NOT NULL CHECK (risk_score >= 0.0 AND risk_score <= 1.0),
                    verdict TEXT NOT NULL CHECK (verdict IN ('BLOCKED', 'FLAGGED', 'SAFE')),
                    risk_category TEXT NOT NULL DEFAULT 'none',
                    matched_rule TEXT NOT NULL,
                    matched_rules_json TEXT NOT NULL DEFAULT '[]',
                    latency_ms REAL NOT NULL CHECK (latency_ms >= 0.0)
                )
                """
            )
            existing_cols = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(scan_logs)").fetchall()
            }
            migrations: tuple[tuple[str, str], ...] = (
                ("content_hash", "ALTER TABLE scan_logs ADD COLUMN content_hash TEXT NOT NULL DEFAULT ''"),
                ("content_length", "ALTER TABLE scan_logs ADD COLUMN content_length INTEGER NOT NULL DEFAULT 0"),
                ("risk_category", "ALTER TABLE scan_logs ADD COLUMN risk_category TEXT NOT NULL DEFAULT 'none'"),
                ("matched_rules_json", "ALTER TABLE scan_logs ADD COLUMN matched_rules_json TEXT NOT NULL DEFAULT '[]'"),
            )
            for col_name, ddl in migrations:
                if col_name not in existing_cols:
                    conn.execute(ddl)

            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_scan_logs_verdict ON scan_logs (verdict)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_scan_logs_timestamp ON scan_logs (timestamp DESC)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_scan_logs_category ON scan_logs (risk_category)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_scan_logs_hash ON scan_logs (content_hash)"
            )
            conn.commit()

    def record_scan(
        self,
        input_text: str,
        risk_score: float,
        verdict: str,
        matched_rule: str,
        latency_ms: float,
        source: str = "tool_output",
        sanitized_text: str | None = None,
        risk_category: str = "none",
        matched_rules: list[str] | None = None,
        preview_chars: int = DEFAULT_PREVIEW_CHARS,
        timestamp_override: str | None = None,
    ) -> int:
        """Persist a privacy-minimized scan record and return its row ID."""
        timestamp = timestamp_override or datetime.now(timezone.utc).isoformat()
        content_hash = compute_content_hash(input_text)
        content_length = len(input_text)
        preview = build_privacy_preview(
            raw_text=input_text,
            sanitized_text=sanitized_text,
            verdict=verdict,
            max_len=preview_chars,
        )
        rules_json = json.dumps(matched_rules if matched_rules is not None else [])
        clamped_score = min(1.0, max(0.0, float(risk_score)))
        clamped_latency = max(0.0, float(latency_ms))

        with closing(self._connect()) as conn:
            cursor = conn.execute(
                """
                INSERT INTO scan_logs (
                    timestamp,
                    source,
                    input_snippet,
                    content_hash,
                    content_length,
                    risk_score,
                    verdict,
                    risk_category,
                    matched_rule,
                    matched_rules_json,
                    latency_ms
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    timestamp,
                    source,
                    preview,
                    content_hash,
                    content_length,
                    clamped_score,
                    verdict,
                    risk_category,
                    matched_rule,
                    rules_json,
                    clamped_latency,
                ),
            )
            conn.commit()
            return int(cursor.lastrowid)

    def query_logs_and_stats(
        self,
        limit: int = 50,
        verdict: str | None = None,
        category: str | None = None,
        search: str | None = None,
    ) -> dict[str, Any]:
        """Return aggregate telemetry and recent privacy-minimized log entries."""
        clauses: list[str] = []
        params: list[Any] = []

        if verdict is not None:
            clauses.append("verdict = ?")
            params.append(verdict)
        if category is not None:
            clauses.append("risk_category = ?")
            params.append(category)
        if search:
            clauses.append("(input_snippet LIKE ? OR matched_rule LIKE ? OR source LIKE ?)")
            like_term = f"%{search}%"
            params.extend([like_term, like_term, like_term])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""

        with closing(self._connect()) as conn:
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

            category_rows = conn.execute(
                """
                SELECT risk_category, COUNT(*) AS count
                FROM scan_logs
                GROUP BY risk_category
                ORDER BY count DESC
                """
            ).fetchall()

            rows = conn.execute(
                f"""
                SELECT
                    id,
                    timestamp,
                    source,
                    input_snippet,
                    content_hash,
                    content_length,
                    risk_score,
                    verdict,
                    risk_category,
                    matched_rule,
                    matched_rules_json,
                    latency_ms
                FROM scan_logs
                {where_sql}
                ORDER BY id DESC
                LIMIT ?
                """,
                (*params, limit),
            ).fetchall()

        logs: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            raw_json = item.pop("matched_rules_json", "[]")
            try:
                parsed_rules = json.loads(raw_json) if raw_json else []
            except json.JSONDecodeError:
                parsed_rules = []
            item["matched_rules"] = parsed_rules
            logs.append(item)

        stats = (
            dict(stats_row)
            if stats_row is not None
            else {
                "total_scans": 0,
                "blocked_count": 0,
                "flagged_count": 0,
                "safe_count": 0,
                "avg_latency_ms": 0.0,
                "max_risk_score": 0.0,
            }
        )
        stats["category_counts"] = {
            row["risk_category"]: int(row["count"]) for row in category_rows
        }

        return {"stats": stats, "logs": logs}

    def query_analytics(self) -> dict[str, Any]:
        """Compute real-time security analytics strictly from persisted scan_logs."""
        with closing(self._connect()) as conn:
            summary_row = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_scans,
                    COALESCE(SUM(CASE WHEN verdict = 'BLOCKED' THEN 1 ELSE 0 END), 0) AS blocked_count,
                    COALESCE(SUM(CASE WHEN verdict = 'FLAGGED' THEN 1 ELSE 0 END), 0) AS flagged_count,
                    COALESCE(SUM(CASE WHEN verdict = 'SAFE' THEN 1 ELSE 0 END), 0) AS safe_count,
                    COALESCE(ROUND(AVG(latency_ms), 3), 0.0) AS avg_latency_ms,
                    COALESCE(MIN(latency_ms), 0.0) AS min_latency_ms,
                    COALESCE(MAX(latency_ms), 0.0) AS max_latency_ms,
                    COALESCE(MAX(risk_score), 0.0) AS max_risk_score
                FROM scan_logs
                """
            ).fetchone()

            cat_rows = conn.execute(
                """
                SELECT risk_category, COUNT(*) AS count
                FROM scan_logs
                GROUP BY risk_category
                ORDER BY count DESC
                """
            ).fetchall()

            channel_rows = conn.execute(
                """
                SELECT source, COUNT(*) AS count
                FROM scan_logs
                GROUP BY source
                ORDER BY count DESC
                """
            ).fetchall()

            lat_rows = conn.execute(
                "SELECT latency_ms FROM scan_logs ORDER BY latency_ms ASC"
            ).fetchall()

        latencies = [float(r["latency_ms"]) for r in lat_rows]
        p95_latency = 0.0
        if latencies:
            idx = min(len(latencies) - 1, int(round(0.95 * (len(latencies) - 1))))
            p95_latency = round(latencies[idx], 3)

        buckets = {
            "<0.5ms": 0,
            "0.5-1ms": 0,
            "1-5ms": 0,
            "5-20ms": 0,
            ">20ms": 0,
        }
        for val in latencies:
            if val < 0.5:
                buckets["<0.5ms"] += 1
            elif val < 1.0:
                buckets["0.5-1ms"] += 1
            elif val < 5.0:
                buckets["1-5ms"] += 1
            elif val <= 20.0:
                buckets["5-20ms"] += 1
            else:
                buckets[">20ms"] += 1

        summary = dict(summary_row) if summary_row is not None else {
            "total_scans": 0,
            "blocked_count": 0,
            "flagged_count": 0,
            "safe_count": 0,
            "avg_latency_ms": 0.0,
            "min_latency_ms": 0.0,
            "max_latency_ms": 0.0,
            "max_risk_score": 0.0,
        }
        summary["p95_latency_ms"] = p95_latency

        return {
            "summary": summary,
            "by_decision": {
                "SAFE": int(summary["safe_count"]),
                "FLAGGED": int(summary["flagged_count"]),
                "BLOCKED": int(summary["blocked_count"]),
            },
            "by_category": {row["risk_category"]: int(row["count"]) for row in cat_rows},
            "by_channel": {row["source"]: int(row["count"]) for row in channel_rows},
            "latency_buckets": buckets,
        }

    def purge_expired(self, retention_days: int = 30) -> int:
        """Delete scan logs older than retention_days and return deleted count."""
        cutoff = (datetime.now(timezone.utc) - timedelta(days=max(1, retention_days))).isoformat()
        with closing(self._connect()) as conn:
            cursor = conn.execute(
                "DELETE FROM scan_logs WHERE timestamp < ?",
                (cutoff,),
            )
            conn.commit()
            return int(cursor.rowcount or 0)


def init_db(db_path: str | Path | None = None) -> None:
    """Create or migrate the scan_logs table and indexes."""
    ScanRepository(db_path).init()


def log_scan(
    input_text: str,
    risk_score: float,
    verdict: str,
    matched_rule: str,
    latency_ms: float,
    source: str = "tool_output",
    db_path: str | Path | None = None,
    *,
    sanitized_text: str | None = None,
    risk_category: str = "none",
    matched_rules: list[str] | None = None,
    preview_chars: int = DEFAULT_PREVIEW_CHARS,
    timestamp_override: str | None = None,
) -> int:
    """Insert a privacy-minimized scan record and return its row ID."""
    return ScanRepository(db_path).record_scan(
        input_text=input_text,
        risk_score=risk_score,
        verdict=verdict,
        matched_rule=matched_rule,
        latency_ms=latency_ms,
        source=source,
        sanitized_text=sanitized_text,
        risk_category=risk_category,
        matched_rules=matched_rules,
        preview_chars=preview_chars,
        timestamp_override=timestamp_override,
    )


def get_logs_and_stats(
    limit: int = 50,
    verdict: str | None = None,
    db_path: str | Path | None = None,
    *,
    category: str | None = None,
    search: str | None = None,
) -> dict[str, Any]:
    """Return aggregate scan metrics and recent log entries."""
    return ScanRepository(db_path).query_logs_and_stats(
        limit=limit,
        verdict=verdict,
        category=category,
        search=search,
    )


def purge_expired_logs(
    retention_days: int = 30,
    db_path: str | Path | None = None,
) -> int:
    """Delete scan records older than retention_days."""
    return ScanRepository(db_path).purge_expired(retention_days=retention_days)
