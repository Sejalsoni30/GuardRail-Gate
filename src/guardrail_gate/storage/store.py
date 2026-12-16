"""Storage repository for PII-safe audit events, policies, allow/deny lists, and reviews."""

from __future__ import annotations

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


class SQLiteStore:
    """Thread-safe local SQLite persistence store (zero external service dependency)."""

    def __init__(self, db_path: Path | str = ":memory:") -> None:
        self._db_path = str(db_path)
        self._lock = threading.RLock()
        if self._db_path != ":memory:":
            Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self._db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock, self._conn:
            if self._db_path != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL;")
                self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    event_id TEXT PRIMARY KEY,
                    request_id TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    tenant_id TEXT NOT NULL,
                    route TEXT NOT NULL,
                    direction TEXT NOT NULL,
                    action TEXT NOT NULL,
                    risk_score REAL NOT NULL,
                    confidence REAL NOT NULL,
                    reason_codes_json TEXT NOT NULL,
                    latency_ms REAL NOT NULL,
                    content_hash TEXT NOT NULL,
                    redacted_preview TEXT NOT NULL,
                    fail_open_triggered INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_events(created_at DESC);

                CREATE TABLE IF NOT EXISTS allow_deny_lists (
                    entry_id TEXT PRIMARY KEY,
                    list_type TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    pattern TEXT NOT NULL,
                    match_type TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    created_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS feedback_records (
                    feedback_id TEXT PRIMARY KEY,
                    request_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    feedback_type TEXT NOT NULL,
                    expected_action TEXT,
                    comment TEXT NOT NULL,
                    created_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS review_queue (
                    item_id TEXT PRIMARY KEY,
                    request_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    route TEXT NOT NULL,
                    risk_score REAL NOT NULL,
                    reason_codes_json TEXT NOT NULL,
                    redacted_preview TEXT NOT NULL,
                    content_hash TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending',
                    resolution_notes TEXT NOT NULL DEFAULT '',
                    created_at REAL NOT NULL,
                    resolved_at REAL
                );

                CREATE TABLE IF NOT EXISTS tenant_policies (
                    tenant_id TEXT PRIMARY KEY,
                    payload_json TEXT NOT NULL,
                    updated_at REAL NOT NULL
                );
                """
            )

    def record_audit(self, event: AuditEvent) -> None:
        with self._lock, self._conn:
            self._conn.execute(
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
        with self._lock:
            if tenant_id is not None and action is not None:
                rows = self._conn.execute(
                    "SELECT * FROM audit_events WHERE tenant_id = ? AND action = ? "
                    "ORDER BY created_at DESC LIMIT ?",
                    (tenant_id, action, capped_limit),
                ).fetchall()
            elif tenant_id is not None:
                rows = self._conn.execute(
                    "SELECT * FROM audit_events WHERE tenant_id = ? "
                    "ORDER BY created_at DESC LIMIT ?",
                    (tenant_id, capped_limit),
                ).fetchall()
            elif action is not None:
                rows = self._conn.execute(
                    "SELECT * FROM audit_events WHERE action = ? ORDER BY created_at DESC LIMIT ?",
                    (action, capped_limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM audit_events ORDER BY created_at DESC LIMIT ?",
                    (capped_limit,),
                ).fetchall()
        return [
            AuditEvent(
                event_id=r["event_id"],
                request_id=r["request_id"],
                created_at=r["created_at"],
                tenant_id=r["tenant_id"],
                route=r["route"],
                direction=r["direction"],
                action=r["action"],
                risk_score=r["risk_score"],
                confidence=r["confidence"],
                reason_codes=json.loads(r["reason_codes_json"]),
                latency_ms=r["latency_ms"],
                content_hash=r["content_hash"],
                redacted_preview=r["redacted_preview"],
                fail_open_triggered=bool(r["fail_open_triggered"]),
            )
            for r in rows
        ]

    def add_list_entry(self, entry: ListEntry) -> ListEntry:
        with self._lock, self._conn:
            self._conn.execute(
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
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM allow_deny_lists
                WHERE list_type = ? AND (tenant_id = ? OR tenant_id = 'default')
                ORDER BY created_at DESC
                """,
                (list_type, tenant_id),
            ).fetchall()
        return [
            ListEntry(
                entry_id=r["entry_id"],
                list_type=r["list_type"],
                tenant_id=r["tenant_id"],
                pattern=r["pattern"],
                match_type=r["match_type"],
                reason=r["reason"],
                created_at=r["created_at"],
            )
            for r in rows
        ]

    def delete_list_entry(self, list_type: Literal["allow", "deny"], entry_id: str) -> bool:
        with self._lock, self._conn:
            cur = self._conn.execute(
                "DELETE FROM allow_deny_lists WHERE list_type = ? AND entry_id = ?",
                (list_type, entry_id),
            )
            return cur.rowcount > 0

    def save_feedback(self, feedback: FeedbackRecord) -> FeedbackRecord:
        with self._lock, self._conn:
            self._conn.execute(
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
        with self._lock, self._conn:
            self._conn.execute(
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
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM review_queue WHERE status = ? ORDER BY created_at DESC LIMIT ?",
                (status, min(500, max(1, limit))),
            ).fetchall()
        return [
            ReviewQueueItem(
                item_id=r["item_id"],
                request_id=r["request_id"],
                tenant_id=r["tenant_id"],
                route=r["route"],
                risk_score=r["risk_score"],
                reason_codes=json.loads(r["reason_codes_json"]),
                redacted_preview=r["redacted_preview"],
                content_hash=r["content_hash"],
                status=r["status"],
                resolution_notes=r["resolution_notes"],
                created_at=r["created_at"],
                resolved_at=r["resolved_at"],
            )
            for r in rows
        ]

    def resolve_review_item(
        self,
        item_id: str,
        resolution: Literal["approve_benign", "confirm_attack"],
        notes: str = "",
    ) -> ReviewQueueItem | None:
        new_status = "approved" if resolution == "approve_benign" else "rejected"
        now = time.time()
        with self._lock, self._conn:
            cur = self._conn.execute(
                """
                UPDATE review_queue
                SET status = ?, resolution_notes = ?, resolved_at = ?
                WHERE item_id = ?
                """,
                (new_status, notes, now, item_id),
            )
            if cur.rowcount == 0:
                return None
            row = self._conn.execute(
                "SELECT * FROM review_queue WHERE item_id = ?", (item_id,)
            ).fetchone()
        if row is None:
            return None
        return ReviewQueueItem(
            item_id=row["item_id"],
            request_id=row["request_id"],
            tenant_id=row["tenant_id"],
            route=row["route"],
            risk_score=row["risk_score"],
            reason_codes=json.loads(row["reason_codes_json"]),
            redacted_preview=row["redacted_preview"],
            content_hash=row["content_hash"],
            status=row["status"],
            resolution_notes=row["resolution_notes"],
            created_at=row["created_at"],
            resolved_at=row["resolved_at"],
        )

    def save_tenant_policy(self, tenant: TenantConfig) -> None:
        with self._lock, self._conn:
            self._conn.execute(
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
        with self._lock:
            rows = self._conn.execute("SELECT payload_json FROM tenant_policies").fetchall()
        return [TenantConfig.model_validate_json(r["payload_json"]) for r in rows]

    def summary_stats(self) -> dict[str, Any]:
        """Aggregate traffic counts, block rate, top triggered rules, and latency summary."""
        with self._lock:
            counts_rows = self._conn.execute(
                "SELECT action, COUNT(*) AS cnt FROM audit_events GROUP BY action"
            ).fetchall()
            recent_rows = self._conn.execute(
                "SELECT reason_codes_json, latency_ms FROM audit_events "
                "ORDER BY created_at DESC LIMIT 1000"
            ).fetchall()
            pending_cnt = self._conn.execute(
                "SELECT COUNT(*) AS cnt FROM review_queue WHERE status = 'pending'"
            ).fetchone()["cnt"]

        by_action = {r["action"]: int(r["cnt"]) for r in counts_rows}
        total = sum(by_action.values())
        blocked = by_action.get("block", 0)
        rule_counts: dict[str, int] = {}
        latencies: list[float] = []
        for r in recent_rows:
            latencies.append(float(r["latency_ms"]))
            for code in json.loads(r["reason_codes_json"]):
                rule_counts[code] = rule_counts.get(code, 0) + 1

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
            "pending_reviews": int(pending_cnt),
            "latency_p50_ms": round(p50, 3),
            "latency_p95_ms": round(p95, 3),
            "top_reasons": [{"reason": k, "count": v} for k, v in top_rules],
        }
