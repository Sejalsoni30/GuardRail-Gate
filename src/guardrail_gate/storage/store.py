"""Storage repository for PII-safe audit events, policies, allow/deny lists, and reviews."""

from __future__ import annotations

import importlib
import json
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Literal, Protocol

from pydantic import BaseModel, Field

from guardrail_gate.policies import TenantConfig


class AuditEvent(BaseModel):
    """PII-safe scan/proxy audit log entry."""

    event_id: str = Field(default_factory=lambda: f"evt_{uuid.uuid4().hex[:16]}")
    request_id: str
    created_at: float = Field(default_factory=time.time)
    tenant_id: str
    route: str
    direction: str
    action: str
    risk_score: float
    confidence: float
    reason_codes: list[str] = Field(default_factory=list)
    latency_ms: float
    content_hash: str
    redacted_preview: str = ""
    fail_open_triggered: bool = False


class ListEntry(BaseModel):
    """Allow-list or deny-list matching rule."""

    entry_id: str = Field(default_factory=lambda: f"lst_{uuid.uuid4().hex[:12]}")
    list_type: Literal["allow", "deny"]
    tenant_id: str = "default"
    pattern: str
    match_type: Literal["exact_hash", "substring", "regex"]
    reason: str = ""
    created_at: float = Field(default_factory=time.time)


class FeedbackRecord(BaseModel):
    """False-positive or false-negative user feedback entry."""

    feedback_id: str = Field(default_factory=lambda: f"fb_{uuid.uuid4().hex[:12]}")
    request_id: str
    tenant_id: str = "default"
    feedback_type: Literal["false_positive", "false_negative"]
    expected_action: str | None = None
    comment: str = ""
    created_at: float = Field(default_factory=time.time)


class ReviewQueueItem(BaseModel):
    """Flagged item awaiting human security review."""

    item_id: str = Field(default_factory=lambda: f"rev_{uuid.uuid4().hex[:12]}")
    request_id: str
    tenant_id: str
    route: str
    risk_score: float
    reason_codes: list[str] = Field(default_factory=list)
    redacted_preview: str = ""
    content_hash: str = ""
    status: Literal["pending", "approved", "rejected"] = "pending"
    resolution_notes: str = ""
    created_at: float = Field(default_factory=time.time)
    resolved_at: float | None = None


class StoreBackend(Protocol):
    """Repository protocol implemented by SQLite (default) and PostgreSQL backends."""

    def record_audit(self, event: AuditEvent) -> None: ...

    def list_audit(
        self, *, tenant_id: str | None = None, action: str | None = None, limit: int = 50
    ) -> list[AuditEvent]: ...

    def add_list_entry(self, entry: ListEntry) -> ListEntry: ...

    def get_list_entries(
        self, list_type: Literal["allow", "deny"], tenant_id: str = "default"
    ) -> list[ListEntry]: ...

    def delete_list_entry(self, list_type: Literal["allow", "deny"], entry_id: str) -> bool: ...

    def save_feedback(self, feedback: FeedbackRecord) -> FeedbackRecord: ...

    def enqueue_review(self, item: ReviewQueueItem) -> ReviewQueueItem: ...

    def list_review_queue(
        self, status: str = "pending", limit: int = 50
    ) -> list[ReviewQueueItem]: ...

    def resolve_review_item(
        self,
        item_id: str,
        resolution: Literal["approve_benign", "confirm_attack"],
        notes: str = "",
    ) -> ReviewQueueItem | None: ...

    def save_tenant_policy(self, tenant: TenantConfig) -> None: ...

    def load_tenant_policies(self) -> list[TenantConfig]: ...

    def summary_stats(self) -> dict[str, Any]: ...


def _ddl_statements(float_type: str) -> tuple[str, ...]:
    return (
        f"""
        CREATE TABLE IF NOT EXISTS audit_events (
            event_id TEXT PRIMARY KEY,
            request_id TEXT NOT NULL,
            created_at {float_type} NOT NULL,
            tenant_id TEXT NOT NULL,
            route TEXT NOT NULL,
            direction TEXT NOT NULL,
            action TEXT NOT NULL,
            risk_score {float_type} NOT NULL,
            confidence {float_type} NOT NULL,
            reason_codes_json TEXT NOT NULL,
            latency_ms {float_type} NOT NULL,
            content_hash TEXT NOT NULL,
            redacted_preview TEXT NOT NULL,
            fail_open_triggered INTEGER NOT NULL DEFAULT 0
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_events(created_at DESC)",
        f"""
        CREATE TABLE IF NOT EXISTS allow_deny_lists (
            entry_id TEXT PRIMARY KEY,
            list_type TEXT NOT NULL,
            tenant_id TEXT NOT NULL,
            pattern TEXT NOT NULL,
            match_type TEXT NOT NULL,
            reason TEXT NOT NULL,
            created_at {float_type} NOT NULL
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS feedback_records (
            feedback_id TEXT PRIMARY KEY,
            request_id TEXT NOT NULL,
            tenant_id TEXT NOT NULL,
            feedback_type TEXT NOT NULL,
            expected_action TEXT,
            comment TEXT NOT NULL,
            created_at {float_type} NOT NULL
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS review_queue (
            item_id TEXT PRIMARY KEY,
            request_id TEXT NOT NULL,
            tenant_id TEXT NOT NULL,
            route TEXT NOT NULL,
            risk_score {float_type} NOT NULL,
            reason_codes_json TEXT NOT NULL,
            redacted_preview TEXT NOT NULL,
            content_hash TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            resolution_notes TEXT NOT NULL DEFAULT '',
            created_at {float_type} NOT NULL,
            resolved_at {float_type}
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS tenant_policies (
            tenant_id TEXT PRIMARY KEY,
            payload_json TEXT NOT NULL,
            updated_at {float_type} NOT NULL
        )
        """,
    )


def _cursor_dicts(cursor: Any) -> list[dict[str, Any]]:
    rows = cursor.fetchall()
    if not rows:
        return []
    first = rows[0]
    if isinstance(first, dict):
        return [dict(r) for r in rows]
    desc = getattr(cursor, "description", None)
    if desc:
        cols = [col[0] for col in desc]
        return [{cols[i]: r[i] for i in range(len(cols))} for r in rows]
    return [dict(r) for r in rows]


def _row_to_review(r: dict[str, Any]) -> ReviewQueueItem:
    return ReviewQueueItem(
        item_id=str(r["item_id"]),
        request_id=str(r["request_id"]),
        tenant_id=str(r["tenant_id"]),
        route=str(r["route"]),
        risk_score=float(r["risk_score"]),
        reason_codes=list(json.loads(str(r["reason_codes_json"]))),
        redacted_preview=str(r["redacted_preview"]),
        content_hash=str(r["content_hash"]),
        status=r["status"],
        resolution_notes=str(r["resolution_notes"]),
        created_at=float(r["created_at"]),
        resolved_at=float(r["resolved_at"]) if r["resolved_at"] is not None else None,
    )


class _BaseSQLStore:
    """Shared DB-API 2.0 persistence implementation parameterized across SQL dialects."""

    _placeholder: str = "?"
    _float_type: str = "REAL"

    def __init__(self, conn: Any) -> None:
        self._conn = conn
        self._lock = threading.RLock()
        self._init_schema()

    def _sql(self, query: str) -> str:
        return query if self._placeholder == "?" else query.replace("?", self._placeholder)

    def _exec_write(self, query: str, params: tuple[Any, ...] = ()) -> int:
        with self._lock:
            cur = self._conn.cursor()
            try:
                cur.execute(self._sql(query), params)
                self._conn.commit()
                return int(getattr(cur, "rowcount", 0) or 0)
            except Exception:
                self._conn.rollback()
                raise
            finally:
                cur.close()

    def _exec_query(self, query: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        with self._lock:
            cur = self._conn.cursor()
            try:
                cur.execute(self._sql(query), params)
                return _cursor_dicts(cur)
            finally:
                cur.close()

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            try:
                for stmt in _ddl_statements(self._float_type):
                    cur.execute(stmt)
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise
            finally:
                cur.close()

    def record_audit(self, event: AuditEvent) -> None:
        self._exec_write(
            """
            INSERT INTO audit_events (
                event_id, request_id, created_at, tenant_id, route, direction,
                action, risk_score, confidence, reason_codes_json, latency_ms,
                content_hash, redacted_preview, fail_open_triggered
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event.event_id,
                event.request_id,
                event.created_at,
                event.tenant_id,
                event.route,
                event.direction,
                event.action,
                event.risk_score,
                event.confidence,
                json.dumps(event.reason_codes),
                event.latency_ms,
                event.content_hash,
                event.redacted_preview,
                1 if event.fail_open_triggered else 0,
            ),
        )

    def list_audit(
        self, *, tenant_id: str | None = None, action: str | None = None, limit: int = 50
    ) -> list[AuditEvent]:
        capped_limit = min(500, max(1, limit))
        if tenant_id is not None and action is not None:
            rows = self._exec_query(
                "SELECT * FROM audit_events WHERE tenant_id = ? AND action = ? "
                "ORDER BY created_at DESC LIMIT ?",
                (tenant_id, action, capped_limit),
            )
        elif tenant_id is not None:
            rows = self._exec_query(
                "SELECT * FROM audit_events WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?",
                (tenant_id, capped_limit),
            )
        elif action is not None:
            rows = self._exec_query(
                "SELECT * FROM audit_events WHERE action = ? ORDER BY created_at DESC LIMIT ?",
                (action, capped_limit),
            )
        else:
            rows = self._exec_query(
                "SELECT * FROM audit_events ORDER BY created_at DESC LIMIT ?",
                (capped_limit,),
            )
        return [
            AuditEvent(
                event_id=str(r["event_id"]),
                request_id=str(r["request_id"]),
                created_at=float(r["created_at"]),
                tenant_id=str(r["tenant_id"]),
                route=str(r["route"]),
                direction=str(r["direction"]),
                action=str(r["action"]),
                risk_score=float(r["risk_score"]),
                confidence=float(r["confidence"]),
                reason_codes=list(json.loads(str(r["reason_codes_json"]))),
                latency_ms=float(r["latency_ms"]),
                content_hash=str(r["content_hash"]),
                redacted_preview=str(r["redacted_preview"]),
                fail_open_triggered=bool(r["fail_open_triggered"]),
            )
            for r in rows
        ]

    def add_list_entry(self, entry: ListEntry) -> ListEntry:
        self._exec_write(
            """
            INSERT INTO allow_deny_lists (
                entry_id, list_type, tenant_id, pattern, match_type, reason, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                entry.entry_id,
                entry.list_type,
                entry.tenant_id,
                entry.pattern,
                entry.match_type,
                entry.reason,
                entry.created_at,
            ),
        )
        return entry

    def get_list_entries(
        self, list_type: Literal["allow", "deny"], tenant_id: str = "default"
    ) -> list[ListEntry]:
        rows = self._exec_query(
            """
            SELECT * FROM allow_deny_lists
            WHERE list_type = ? AND (tenant_id = ? OR tenant_id = 'default')
            ORDER BY created_at DESC
            """,
            (list_type, tenant_id),
        )
        return [
            ListEntry(
                entry_id=str(r["entry_id"]),
                list_type=r["list_type"],
                tenant_id=str(r["tenant_id"]),
                pattern=str(r["pattern"]),
                match_type=r["match_type"],
                reason=str(r["reason"]),
                created_at=float(r["created_at"]),
            )
            for r in rows
        ]

    def delete_list_entry(self, list_type: Literal["allow", "deny"], entry_id: str) -> bool:
        rowcount = self._exec_write(
            "DELETE FROM allow_deny_lists WHERE list_type = ? AND entry_id = ?",
            (list_type, entry_id),
        )
        return rowcount > 0

    def save_feedback(self, feedback: FeedbackRecord) -> FeedbackRecord:
        self._exec_write(
            """
            INSERT INTO feedback_records (
                feedback_id, request_id, tenant_id, feedback_type,
                expected_action, comment, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                feedback.feedback_id,
                feedback.request_id,
                feedback.tenant_id,
                feedback.feedback_type,
                feedback.expected_action,
                feedback.comment,
                feedback.created_at,
            ),
        )
        return feedback

    def enqueue_review(self, item: ReviewQueueItem) -> ReviewQueueItem:
        self._exec_write(
            """
            INSERT INTO review_queue (
                item_id, request_id, tenant_id, route, risk_score,
                reason_codes_json, redacted_preview, content_hash,
                status, resolution_notes, created_at, resolved_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                item.item_id,
                item.request_id,
                item.tenant_id,
                item.route,
                item.risk_score,
                json.dumps(item.reason_codes),
                item.redacted_preview,
                item.content_hash,
                item.status,
                item.resolution_notes,
                item.created_at,
                item.resolved_at,
            ),
        )
        return item

    def list_review_queue(self, status: str = "pending", limit: int = 50) -> list[ReviewQueueItem]:
        rows = self._exec_query(
            "SELECT * FROM review_queue WHERE status = ? ORDER BY created_at DESC LIMIT ?",
            (status, min(500, max(1, limit))),
        )
        return [_row_to_review(r) for r in rows]

    def resolve_review_item(
        self,
        item_id: str,
        resolution: Literal["approve_benign", "confirm_attack"],
        notes: str = "",
    ) -> ReviewQueueItem | None:
        new_status = "approved" if resolution == "approve_benign" else "rejected"
        now = time.time()
        with self._lock:
            rowcount = self._exec_write(
                """
                UPDATE review_queue
                SET status = ?, resolution_notes = ?, resolved_at = ?
                WHERE item_id = ?
                """,
                (new_status, notes, now, item_id),
            )
            if rowcount == 0:
                return None
            rows = self._exec_query("SELECT * FROM review_queue WHERE item_id = ?", (item_id,))
        if not rows:
            return None
        return _row_to_review(rows[0])

    def save_tenant_policy(self, tenant: TenantConfig) -> None:
        self._exec_write(
            """
            INSERT INTO tenant_policies (tenant_id, payload_json, updated_at)
            VALUES (?, ?, ?)
            ON CONFLICT(tenant_id) DO UPDATE SET
                payload_json = excluded.payload_json,
                updated_at = excluded.updated_at
            """,
            (tenant.tenant_id, tenant.model_dump_json(), time.time()),
        )

    def load_tenant_policies(self) -> list[TenantConfig]:
        rows = self._exec_query("SELECT payload_json FROM tenant_policies")
        return [TenantConfig.model_validate_json(str(r["payload_json"])) for r in rows]

    def summary_stats(self) -> dict[str, Any]:
        """Aggregate traffic counts, block rate, top triggered rules, and latency summary."""
        with self._lock:
            counts_rows = self._exec_query(
                "SELECT action, COUNT(*) AS cnt FROM audit_events GROUP BY action"
            )
            recent_rows = self._exec_query(
                "SELECT reason_codes_json, latency_ms FROM audit_events "
                "ORDER BY created_at DESC LIMIT 1000"
            )
            pending_rows = self._exec_query(
                "SELECT COUNT(*) AS cnt FROM review_queue WHERE status = 'pending'"
            )

        pending_cnt = int(pending_rows[0]["cnt"]) if pending_rows else 0
        by_action = {str(r["action"]): int(r["cnt"]) for r in counts_rows}
        total = sum(by_action.values())
        blocked = by_action.get("block", 0)
        rule_counts: dict[str, int] = {}
        latencies: list[float] = []
        for r in recent_rows:
            latencies.append(float(r["latency_ms"]))
            for code in json.loads(str(r["reason_codes_json"])):
                rule_counts[str(code)] = rule_counts.get(str(code), 0) + 1

        sorted_lat = sorted(latencies)
        p50 = sorted_lat[len(sorted_lat) // 2] if sorted_lat else 0.0
        p95 = (
            sorted_lat[min(len(sorted_lat) - 1, int(0.95 * len(sorted_lat)))] if sorted_lat else 0.0
        )
        top_rules = sorted(rule_counts.items(), key=lambda x: x[1], reverse=True)[:10]

        return {
            "total_requests": total,
            "by_action": by_action,
            "block_rate": round(blocked / total, 4) if total else 0.0,
            "pending_reviews": pending_cnt,
            "latency_p50_ms": round(p50, 3),
            "latency_p95_ms": round(p95, 3),
            "top_reasons": [{"reason": k, "count": v} for k, v in top_rules],
        }


class SQLiteStore(_BaseSQLStore):
    """Thread-safe local SQLite persistence store (zero external service dependency)."""

    _placeholder = "?"
    _float_type = "REAL"

    def __init__(self, db_path: Path | str = ":memory:") -> None:
        self._db_path = str(db_path)
        if self._db_path != ":memory:":
            Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self._db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        super().__init__(conn)

    def _init_schema(self) -> None:
        if self._db_path != ":memory:":
            with self._lock:
                self._conn.execute("PRAGMA journal_mode=WAL;")
                self._conn.execute("PRAGMA synchronous=NORMAL;")
                self._conn.commit()
        super()._init_schema()


class PostgresStore(_BaseSQLStore):
    """PostgreSQL persistence backend implementing `StoreBackend` via `psycopg`."""

    _placeholder = "%s"
    # 64-bit IEEE float preserves full Unix epoch sub-second timestamps cleanly.
    _float_type = "DOUBLE PRECISION"

    def __init__(self, database_url: str, *, connection: Any | None = None) -> None:
        self.database_url = database_url
        if connection is None:
            try:
                psycopg = importlib.import_module("psycopg")
            except ImportError as exc:
                raise RuntimeError(
                    "PostgreSQL backend requires psycopg. "
                    "Install with: pip install 'guardrail-gate[postgres]'"
                ) from exc
            connection = psycopg.connect(database_url)
        super().__init__(connection)


def create_store(
    database_path: Path | str = "guardrail_gate.db",
    database_url: str | None = None,
) -> StoreBackend:
    """Instantiate the configured persistence backend (`PostgresStore` or `SQLiteStore`)."""
    if database_url:
        normalized = database_url.strip()
        if normalized.startswith(("postgresql://", "postgres://")):
            return PostgresStore(normalized)
        if normalized.startswith("sqlite:///"):
            return SQLiteStore(normalized.removeprefix("sqlite:///") or ":memory:")
        raise ValueError(f"Unsupported database_url scheme: {database_url}")
    return SQLiteStore(database_path)
