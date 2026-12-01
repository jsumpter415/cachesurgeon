"""SQLite telemetry, Prefix X-Ray, and zero-plaintext security audit ledger."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class TelemetryLedger:
    """Thread-safe SQLite store for CacheSurgeon savings, prefix diffs, and security incidents."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS requests (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    original_model TEXT NOT NULL,
                    target_model TEXT NOT NULL,
                    route_reason TEXT NOT NULL,
                    prompt_tokens INTEGER NOT NULL DEFAULT 0,
                    cached_tokens INTEGER NOT NULL DEFAULT 0,
                    cache_creation_tokens INTEGER NOT NULL DEFAULT 0,
                    cache_creation_5m_tokens INTEGER NOT NULL DEFAULT 0,
                    cache_creation_1h_tokens INTEGER NOT NULL DEFAULT 0,
                    cache_creation_unknown_tokens INTEGER NOT NULL DEFAULT 0,
                    completion_tokens INTEGER NOT NULL DEFAULT 0,
                    is_stream INTEGER NOT NULL DEFAULT 0,
                    usage_observed INTEGER DEFAULT NULL,
                    raw_cost_usd REAL NOT NULL DEFAULT 0.0,
                    actual_cost_usd REAL NOT NULL DEFAULT 0.0,
                    saved_usd REAL NOT NULL DEFAULT 0.0,
                    ttft_ms INTEGER NOT NULL DEFAULT 0,
                    total_ms INTEGER NOT NULL DEFAULT 0,
                    proxy_overhead_ms REAL NOT NULL DEFAULT 0.0,
                    raw_prefix_hash TEXT NOT NULL DEFAULT '',
                    healed_prefix_hash TEXT NOT NULL DEFAULT '',
                    fixes_json TEXT NOT NULL DEFAULT '[]',
                    cache_miss_prevented INTEGER NOT NULL DEFAULT 0,
                    secrets_redacted INTEGER NOT NULL DEFAULT 0,
                    tools_blocked INTEGER NOT NULL DEFAULT 0,
                    breaker_action TEXT NOT NULL DEFAULT 'allow',
                    raw_preview TEXT NOT NULL DEFAULT '',
                    healed_preview TEXT NOT NULL DEFAULT '',
                    is_demo INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS incidents (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    meta_json TEXT NOT NULL DEFAULT '{}',
                    is_demo INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS issued_licenses (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    tier TEXT NOT NULL,
                    org TEXT NOT NULL,
                    seats INTEGER NOT NULL,
                    customer_email TEXT NOT NULL DEFAULT '',
                    key_fingerprint TEXT NOT NULL,
                    event_id TEXT NOT NULL DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS processed_webhook_events (
                    event_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    event_type TEXT NOT NULL DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS billing_fulfillments (
                    fulfillment_id TEXT PRIMARY KEY,
                    payload_encrypted TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending',
                    lease_until REAL NOT NULL DEFAULT 0,
                    claim_token TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );
                """
            )
            cols = {r["name"] for r in conn.execute("PRAGMA table_info(requests)").fetchall()}
            if "proxy_overhead_ms" not in cols:
                conn.execute("ALTER TABLE requests ADD COLUMN proxy_overhead_ms REAL NOT NULL DEFAULT 0.0")
            if "tools_blocked" not in cols:
                conn.execute("ALTER TABLE requests ADD COLUMN tools_blocked INTEGER NOT NULL DEFAULT 0")
            if "cache_creation_tokens" not in cols:
                conn.execute("ALTER TABLE requests ADD COLUMN cache_creation_tokens INTEGER NOT NULL DEFAULT 0")
            if "cache_creation_5m_tokens" not in cols:
                conn.execute("ALTER TABLE requests ADD COLUMN cache_creation_5m_tokens INTEGER NOT NULL DEFAULT 0")
            if "cache_creation_1h_tokens" not in cols:
                conn.execute("ALTER TABLE requests ADD COLUMN cache_creation_1h_tokens INTEGER NOT NULL DEFAULT 0")
            if "cache_creation_unknown_tokens" not in cols:
                conn.execute("ALTER TABLE requests ADD COLUMN cache_creation_unknown_tokens INTEGER NOT NULL DEFAULT 0")
            if "is_stream" not in cols:
                conn.execute("ALTER TABLE requests ADD COLUMN is_stream INTEGER NOT NULL DEFAULT 0")
            if "usage_observed" not in cols:
                # Leave legacy pre-migration rows as NULL (unknown telemetry status), never upgrading them to 1.
                conn.execute("ALTER TABLE requests ADD COLUMN usage_observed INTEGER DEFAULT NULL")
            lic_cols = {r["name"] for r in conn.execute("PRAGMA table_info(issued_licenses)").fetchall()}
            if "event_id" not in lic_cols:
                conn.execute("ALTER TABLE issued_licenses ADD COLUMN event_id TEXT NOT NULL DEFAULT ''")

    def record_request(self, record: dict[str, Any]) -> int:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO requests (
                    created_at, session_id, provider, original_model, target_model, route_reason,
                    prompt_tokens, cached_tokens, cache_creation_tokens,
                    cache_creation_5m_tokens, cache_creation_1h_tokens, cache_creation_unknown_tokens,
                    completion_tokens, is_stream, usage_observed,
                    raw_cost_usd, actual_cost_usd, saved_usd,
                    ttft_ms, total_ms, proxy_overhead_ms, raw_prefix_hash, healed_prefix_hash,
                    fixes_json, cache_miss_prevented, secrets_redacted, tools_blocked,
                    breaker_action, raw_preview, healed_preview, is_demo
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.get("created_at") or _utc_now(),
                    record.get("session_id", "default"),
                    record.get("provider", "openai"),
                    record.get("original_model", ""),
                    record.get("target_model", ""),
                    record.get("route_reason", "primary_upstream"),
                    int(record.get("prompt_tokens", 0)),
                    int(record.get("cached_tokens", 0)),
                    int(record.get("cache_creation_tokens", 0)),
                    int(record.get("cache_creation_5m_tokens", 0)),
                    int(record.get("cache_creation_1h_tokens", 0)),
                    int(record.get("cache_creation_unknown_tokens", 0)),
                    int(record.get("completion_tokens", 0)),
                    1 if record.get("is_stream") else 0,
                    (1 if record["usage_observed"] else 0) if "usage_observed" in record and record["usage_observed"] is not None else None,
                    float(record.get("raw_cost_usd", 0.0)),
                    float(record.get("actual_cost_usd", 0.0)),
                    float(record.get("saved_usd", 0.0)),
                    int(record.get("ttft_ms", 0)),
                    int(record.get("total_ms", 0)),
                    float(record.get("proxy_overhead_ms", 0.0)),
                    record.get("raw_prefix_hash", ""),
                    record.get("healed_prefix_hash", ""),
                    json.dumps(record.get("fixes_applied", [])),
                    1 if record.get("cache_miss_prevented") else 0,
                    int(record.get("secrets_redacted", 0)),
                    int(record.get("tools_blocked", 0)),
                    record.get("breaker_action", "allow"),
                    record.get("raw_preview", "")[:360],
                    record.get("healed_preview", "")[:360],
                    1 if record.get("is_demo") else 0,
                ),
            )
            return int(cur.lastrowid or 0)

    def record_incident(
        self,
        session_id: str,
        kind: str,
        severity: str,
        summary: str,
        meta: dict[str, Any] | None = None,
        is_demo: bool = False,
    ) -> int:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO incidents (created_at, session_id, kind, severity, summary, meta_json, is_demo)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    _utc_now(),
                    session_id,
                    kind,
                    severity,
                    summary,
                    json.dumps(meta or {}),
                    1 if is_demo else 0,
                ),
            )
            return int(cur.lastrowid or 0)

    def summary(self) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_requests,
                    COALESCE(SUM(prompt_tokens), 0) AS total_prompt_tokens,
                    COALESCE(SUM(cached_tokens), 0) AS total_cached_tokens,
                    COALESCE(SUM(completion_tokens), 0) AS total_completion_tokens,
                    COALESCE(SUM(raw_cost_usd), 0.0) AS total_raw_usd,
                    COALESCE(SUM(actual_cost_usd), 0.0) AS total_actual_usd,
                    COALESCE(SUM(saved_usd), 0.0) AS total_saved_usd,
                    COALESCE(AVG(NULLIF(ttft_ms, 0)), 0.0) AS avg_ttft_ms,
                    COALESCE(AVG(NULLIF(proxy_overhead_ms, 0)), 0.0) AS avg_overhead_ms,
                    COALESCE(SUM(cache_miss_prevented), 0) AS cache_misses_prevented,
                    COALESCE(SUM(CASE WHEN fixes_json != '[]' THEN 1 ELSE 0 END), 0) AS prefixes_healed,
                    COALESCE(SUM(secrets_redacted), 0) AS secrets_redacted,
                    COALESCE(SUM(tools_blocked), 0) AS tools_blocked
                FROM requests
                """
            ).fetchone()
            inc_rows = conn.execute(
                "SELECT kind, COUNT(*) AS c FROM incidents GROUP BY kind"
            ).fetchall()

        inc_counts = {r["kind"]: int(r["c"]) for r in inc_rows}
        prompt_tokens = int(row["total_prompt_tokens"])
        cached_tokens = int(row["total_cached_tokens"])
        raw_usd = float(row["total_raw_usd"])
        saved_usd = float(row["total_saved_usd"])
        cache_hit_pct = round((cached_tokens / prompt_tokens) * 100.0, 1) if prompt_tokens else 0.0
        savings_pct = round((saved_usd / raw_usd) * 100.0, 1) if raw_usd > 0 else 0.0

        return {
            "total_requests": int(row["total_requests"]),
            "total_prompt_tokens": prompt_tokens,
            "total_cached_tokens": cached_tokens,
            "total_completion_tokens": int(row["total_completion_tokens"]),
            "cache_hit_pct": cache_hit_pct,
            "total_raw_usd": round(raw_usd, 4),
            "total_actual_usd": round(float(row["total_actual_usd"]), 4),
            "total_saved_usd": round(saved_usd, 4),
            "savings_pct": savings_pct,
            "avg_ttft_ms": round(float(row["avg_ttft_ms"]), 1),
            "avg_overhead_ms": round(float(row["avg_overhead_ms"]), 2),
            "cache_misses_prevented": int(row["cache_misses_prevented"]),
            "prefixes_healed": int(row["prefixes_healed"]),
            "secrets_redacted": int(row["secrets_redacted"]),
            "tools_blocked": int(row["tools_blocked"]),
            "loops_halted": inc_counts.get("loop_pivoted", 0) + inc_counts.get("breaker_tripped", 0),
            "failovers": inc_counts.get("cloud_failover_to_local", 0)
            + inc_counts.get("same_family_failover", 0),
            "incidents_by_kind": inc_counts,
        }

    def recent_requests(self, limit: int = 40) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM requests ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        results = []
        for r in rows:
            item = dict(r)
            item["fixes_applied"] = json.loads(item.pop("fixes_json", "[]"))
            item["cache_miss_prevented"] = bool(item["cache_miss_prevented"])
            item["is_demo"] = bool(item["is_demo"])
            results.append(item)
        return results

    def recent_incidents(self, limit: int = 30) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM incidents ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        out = []
        for r in rows:
            item = dict(r)
            item["meta"] = json.loads(item.pop("meta_json", "{}"))
            item["is_demo"] = bool(item["is_demo"])
            out.append(item)
        return out

    def prepare_billing_fulfillment(
        self, fulfillment_id: str, event_id: str, payload_encrypted: str, license_record: dict[str, Any],
    ) -> dict[str, Any] | None:
        """Atomically retain one license and encrypted retry payload, including across processes."""
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            existing = conn.execute(
                "SELECT * FROM billing_fulfillments WHERE fulfillment_id = ?", (fulfillment_id,),
            ).fetchone()
            if existing:
                return dict(existing)
            # Pre-outbox events retain their existing duplicate behavior. Historical delivery
            # failures cannot be safely inferred from the old schema.
            if event_id and conn.execute(
                "SELECT 1 FROM processed_webhook_events WHERE event_id = ?", (event_id,),
            ).fetchone():
                return None
            conn.execute(
                "INSERT INTO billing_fulfillments (fulfillment_id, payload_encrypted, created_at) VALUES (?, ?, ?)",
                (fulfillment_id, payload_encrypted, _utc_now()),
            )
            conn.execute(
                """INSERT INTO issued_licenses
                (created_at, tier, org, seats, customer_email, key_fingerprint, event_id)
                VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (_utc_now(), license_record["tier"], license_record["org"], license_record["seats"],
                 license_record["customer_email"], license_record["key_fingerprint"], event_id),
            )
            return dict(conn.execute(
                "SELECT * FROM billing_fulfillments WHERE fulfillment_id = ?", (fulfillment_id,),
            ).fetchone())

    def claim_billing_delivery(self, fulfillment_id: str, lease_seconds: int = 60) -> str | None:
        token = uuid4().hex
        now = time.time()
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """UPDATE billing_fulfillments SET status = 'sending', claim_token = ?, lease_until = ?
                WHERE fulfillment_id = ? AND status != 'sent' AND lease_until <= ?""",
                (token, now + lease_seconds, fulfillment_id, now),
            )
            return token if cur.rowcount == 1 else None

    def finish_billing_delivery(
        self, fulfillment_id: str, token: str, *, sent: bool, event_id: str, event_type: str,
    ) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """UPDATE billing_fulfillments SET status = ?, claim_token = '', lease_until = 0
                WHERE fulfillment_id = ? AND claim_token = ?""",
                ('sent' if sent else 'pending', fulfillment_id, token),
            )
            if cur.rowcount != 1:
                return False
            if sent and event_id:
                conn.execute(
                    "INSERT OR IGNORE INTO processed_webhook_events (event_id, created_at, event_type) VALUES (?, ?, ?)",
                    (event_id, _utc_now(), event_type),
                )
            return True

    def claim_webhook_event(self, event_id: str, event_type: str = "") -> bool:
        """Atomically claims a webhook event ID. Returns False if already processed (idempotency)."""
        cleaned = (event_id or "").strip()
        if not cleaned:
            return True
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                INSERT OR IGNORE INTO processed_webhook_events (event_id, created_at, event_type)
                VALUES (?, ?, ?)
                """,
                (cleaned, _utc_now(), event_type),
            )
            return cur.rowcount == 1

    def record_issued_license(
        self,
        tier: str,
        org: str,
        seats: int,
        customer_email: str,
        key_fingerprint: str,
        event_id: str = "",
    ) -> int:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO issued_licenses (created_at, tier, org, seats, customer_email, key_fingerprint, event_id)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (_utc_now(), tier, org, int(seats), customer_email, key_fingerprint, event_id),
            )
            return int(cur.lastrowid or 0)

    def prometheus_metrics(self, ttl_stats: dict[str, Any] | None = None) -> str:
        """Renders Prometheus text exposition format metrics for Grafana / Datadog scraping."""
        s = self.summary()
        ttl = ttl_stats or {}
        lines = [
            "# HELP cachesurgeon_requests_total Total proxied agent requests.",
            "# TYPE cachesurgeon_requests_total counter",
            f"cachesurgeon_requests_total {s['total_requests']}",
            "# HELP cachesurgeon_prompt_tokens_total Total prompt tokens observed.",
            "# TYPE cachesurgeon_prompt_tokens_total counter",
            f"cachesurgeon_prompt_tokens_total {s['total_prompt_tokens']}",
            "# HELP cachesurgeon_cached_tokens_total Total prompt tokens served from KV cache.",
            "# TYPE cachesurgeon_cached_tokens_total counter",
            f"cachesurgeon_cached_tokens_total {s['total_cached_tokens']}",
            "# HELP cachesurgeon_saved_usd_total Verified USD saved via prefix healing and routing.",
            "# TYPE cachesurgeon_saved_usd_total counter",
            f"cachesurgeon_saved_usd_total {s['total_saved_usd']}",
            "# HELP cachesurgeon_secrets_redacted_total Total credentials and PII blocked before egress.",
            "# TYPE cachesurgeon_secrets_redacted_total counter",
            f"cachesurgeon_secrets_redacted_total {s['secrets_redacted']}",
            "# HELP cachesurgeon_tools_blocked_total Total destructive tool calls blocked pre-execution.",
            "# TYPE cachesurgeon_tools_blocked_total counter",
            f"cachesurgeon_tools_blocked_total {s['tools_blocked']}",
            "# HELP cachesurgeon_loops_halted_total Total runaway agent loops pivoted or tripped.",
            "# TYPE cachesurgeon_loops_halted_total counter",
            f"cachesurgeon_loops_halted_total {s['loops_halted']}",
            "# HELP cachesurgeon_proxy_overhead_ms Average surgical proxy overhead in milliseconds.",
            "# TYPE cachesurgeon_proxy_overhead_ms gauge",
            f"cachesurgeon_proxy_overhead_ms {s['avg_overhead_ms']}",
            "# HELP cachesurgeon_ttl_net_saved_usd Recorded TTL keep-alive net USD (0.0 when passive/no pings sent).",
            "# TYPE cachesurgeon_ttl_net_saved_usd counter",
            f"cachesurgeon_ttl_net_saved_usd {ttl.get('net_ttl_saved_usd', 0.0)}",
        ]
        return "\n".join(lines) + "\n"

    def session_spend_totals(self, limit: int = 2048) -> dict[str, float]:
        """Returns persisted non-demo USD spend totals per session for restart hydration."""
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT session_id, COALESCE(SUM(actual_cost_usd), 0.0) AS total_usd
                FROM requests
                WHERE is_demo = 0
                GROUP BY session_id
                ORDER BY MAX(id) DESC
                LIMIT ?
                """,
                (max(1, int(limit)),),
            ).fetchall()
            return {
                str(r["session_id"]): round(float(r["total_usd"] or 0.0), 6)
                for r in reversed(rows)
                if float(r["total_usd"] or 0.0) > 0.0
            }

    def clear_all(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM requests")
            conn.execute("DELETE FROM incidents")
