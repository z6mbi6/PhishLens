from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID, uuid4

from .schemas import AnalysisResponse, ReportCreate, ReportDetail, ReportSummary


class ReportNotFound(LookupError):
    pass


class ReportRepository:
    def __init__(self, database_path: str | Path) -> None:
        self.database_path = str(database_path)
        if self.database_path != ":memory:":
            Path(self.database_path).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.database_path, timeout=5)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 5000")
        return connection

    def initialize(self) -> None:
        with self._connect() as connection:
            if self.database_path != ":memory:":
                connection.execute("PRAGMA journal_mode = WAL")
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS reports (
                    id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    target TEXT NOT NULL,
                    hostname TEXT NOT NULL,
                    risk_score INTEGER NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
                    risk_level TEXT NOT NULL,
                    notes TEXT NOT NULL,
                    tags_json TEXT NOT NULL,
                    analysis_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS reports_created_at_idx
                    ON reports (created_at DESC);
                CREATE INDEX IF NOT EXISTS reports_hostname_idx
                    ON reports (hostname);
                """
            )

    def healthcheck(self) -> None:
        with self._connect() as connection:
            connection.execute("SELECT 1").fetchone()

    def create(self, payload: ReportCreate) -> ReportDetail:
        report_id = uuid4()
        created_at = datetime.now(timezone.utc)
        target = payload.analysis.target.normalized_url or payload.analysis.target.hostname
        title = payload.title or f"Investigation: {payload.analysis.target.hostname}"
        analysis_json = payload.analysis.model_dump_json()
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO reports (
                    id, title, target, hostname, risk_score, risk_level,
                    notes, tags_json, analysis_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(report_id),
                    title,
                    target,
                    payload.analysis.target.hostname,
                    payload.analysis.score,
                    payload.analysis.risk_level.value,
                    payload.notes,
                    json.dumps(payload.tags),
                    analysis_json,
                    created_at.isoformat(),
                ),
            )
        return ReportDetail(
            id=report_id,
            title=title,
            target=target,
            hostname=payload.analysis.target.hostname,
            risk_score=payload.analysis.score,
            risk_level=payload.analysis.risk_level,
            tags=payload.tags,
            created_at=created_at,
            notes=payload.notes,
            analysis=payload.analysis,
        )

    @staticmethod
    def _summary(row: sqlite3.Row) -> ReportSummary:
        return ReportSummary(
            id=UUID(row["id"]),
            title=row["title"],
            target=row["target"],
            hostname=row["hostname"],
            risk_score=row["risk_score"],
            risk_level=row["risk_level"],
            tags=json.loads(row["tags_json"]),
            created_at=datetime.fromisoformat(row["created_at"]),
        )

    def get(self, report_id: UUID) -> ReportDetail:
        with self._connect() as connection:
            row = connection.execute("SELECT * FROM reports WHERE id = ?", (str(report_id),)).fetchone()
        if row is None:
            raise ReportNotFound(str(report_id))
        summary = self._summary(row)
        return ReportDetail(
            **summary.model_dump(),
            notes=row["notes"],
            analysis=AnalysisResponse.model_validate_json(row["analysis_json"]),
        )

    def list(self, *, limit: int, offset: int) -> tuple[list[ReportSummary], int]:
        with self._connect() as connection:
            total = int(connection.execute("SELECT COUNT(*) FROM reports").fetchone()[0])
            rows = connection.execute(
                "SELECT * FROM reports ORDER BY created_at DESC LIMIT ? OFFSET ?",
                (limit, offset),
            ).fetchall()
        return [self._summary(row) for row in rows], total
