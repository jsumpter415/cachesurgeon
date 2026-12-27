"""SQLite telemetry, Prefix X-Ray, and zero-plaintext security audit ledger."""

from __future__ import annotations

import csv
import io
import json
import os
import sqlite3
import stat
import threading
import time
from copy import deepcopy
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4


# Older clients could spell the anonymous/default label with different casing.
_LEGACY_LABEL = "CASE WHEN lower(session_id) = 'default' THEN 'default' ELSE session_id END"
_UNASSIGNED_CHARGE = "budget_session IS NULL AND is_demo = 0 AND actual_cost_usd > 0"

_TOOL_PINS_SCHEMA = """
CREATE TABLE IF NOT EXISTS tool_pins (
    session_id TEXT NOT NULL DEFAULT '',
    tool_name TEXT NOT NULL,
    canonical_hash TEXT NOT NULL,
    description_snapshot TEXT NOT NULL,
    schema_snapshot TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pinned',
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    mutation_count INTEGER NOT NULL DEFAULT 0,
    last_diff_summary TEXT NOT NULL DEFAULT '',
    seen_calls INTEGER NOT NULL DEFAULT 0,
    seen_declarations INTEGER NOT NULL DEFAULT 0,
    avg_schema_tokens INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (session_id, tool_name)
);
"""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _is_posix_root() -> bool:
    geteuid = getattr(os, "geteuid", None)
    return bool(callable(geteuid) and geteuid() == 0)


def _csv_safe(value: Any) -> Any:
    if isinstance(value, str) and value:
        stripped = value.lstrip(" \n")
        if stripped and stripped[0] in ("=", "+", "-", "@", "\t", "\r"):
            return f"'{value}"
    return value


def finops_chargeback_csv(report: dict[str, Any]) -> str:
    """Renders a FinOps chargeback report to CSV with spreadsheet formula-injection neutralization."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "dimension",
            "key",
            "requests",
            "prompt_tokens",
            "cached_tokens",
            "cache_hit_pct",
            "raw_cost_usd",
            "actual_cost_usd",
            "cache_saved_usd",
            "blocked_loop_saved_usd",
            "total_saved_usd",
            "tool_result_tokens_saved",
            "schema_tokens_saved",
            "total_context_tokens_saved",
            "tools_blocked",
            "loops_halted",
            "rolling_24h_usd",
        ]
    )
    sections = (
        ("team", "by_team", "team", "rolling_24h_team_spend_usd"),
        ("seat", "by_seat", "seat_id", "rolling_24h_spend_usd"),
        ("repo", "by_repo", "repo", ""),
        ("model", "by_model", "model", ""),
        ("session", "by_session", "session_id", ""),
    )
    for dimension, section_key, id_key, rolling_key in sections:
        for row in report.get(section_key, []):
            if not isinstance(row, dict):
                continue
            writer.writerow(
                [
                    dimension,
                    _csv_safe(str(row.get(id_key, ""))),
                    row.get("requests", 0),
                    row.get("prompt_tokens", 0),
                    row.get("cached_tokens", 0),
                    row.get("cache_hit_pct", 0.0),
                    row.get("raw_cost_usd", 0.0),
                    row.get("actual_cost_usd", 0.0),
                    row.get("cache_saved_usd", 0.0),
                    row.get("blocked_loop_saved_usd", 0.0),
                    row.get("total_saved_usd", 0.0),
                    row.get("tool_result_tokens_saved", 0),
                    row.get("schema_tokens_saved", 0),
                    row.get("total_context_tokens_saved", 0),
                    row.get("tools_blocked", 0),
                    row.get("loops_halted", 0),
                    row.get(rolling_key, "") if rolling_key else "",
                ]
            )
    return buf.getvalue()


class _ClosingConnection(sqlite3.Connection):
    """sqlite3.Connection whose context manager commits/rolls back and closes the handle."""

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> Any:
        try:
            return super().__exit__(exc_type, exc_val, exc_tb)
        finally:
            self.close()


class TelemetryLedger:
    """Thread-safe SQLite store for CacheSurgeon savings, prefix diffs, and security incidents."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        parent = self.db_path.parent
        if parent.exists() and not parent.is_dir():
            raise OSError(f"Storage path '{parent}' exists and is not a directory.")
        parent.mkdir(parents=True, exist_ok=True)
        if os.name != "nt" and not _is_posix_root() and not os.access(parent, os.R_OK | os.W_OK | os.X_OK):
            raise PermissionError(f"Storage directory '{parent}' is not readable and writable.")
        if self.db_path.exists():
            if not self.db_path.is_file():
                raise OSError(f"Database path '{self.db_path}' is not a regular file.")
            if not _is_posix_root() and not os.access(self.db_path, os.R_OK | os.W_OK):
                raise PermissionError(f"Database file '{self.db_path}' is read-only or inaccessible.")
        for suffix in ("-wal", "-shm", "-journal"):
            sidecar = Path(f"{self.db_path}{suffix}")
            try:
                st = sidecar.stat()
            except FileNotFoundError:
                continue
            except OSError:
                # Windows may transiently return WinError 5 (delete-pending) while SQLite unlinks -wal/-shm
                if os.name == "nt":
                    continue
                raise PermissionError(f"Database sidecar '{sidecar}' is read-only or invalid.")
            if not stat.S_ISREG(st.st_mode):
                raise PermissionError(f"Database sidecar '{sidecar}' is read-only or invalid.")
            if not _is_posix_root() and not os.access(sidecar, os.R_OK | os.W_OK):
                # Re-check existence in case another process's SQLite close just unlinked the sidecar
                if sidecar.exists():
                    raise PermissionError(f"Database sidecar '{sidecar}' is read-only or invalid.")
        self._lock = threading.Lock()
        self._summary_cache: dict[bool, dict[str, Any]] | None = None
        self._summary_cache_sig: tuple[Any, ...] | None = None
        self._init_schema()

    def _db_file_signature(self) -> tuple[Any, ...]:
        """Lightweight cross-process invalidation signature for the SQLite files."""
        stats: list[Any] = []
        for path in (self.db_path, Path(f"{self.db_path}-wal"), Path(f"{self.db_path}-journal")):
            try:
                st = path.stat()
                stats.append((st.st_ino, st.st_size, st.st_mtime_ns))
            except OSError:
                stats.append(None)

        db_change_counter: bytes | None = None
        try:
            with self.db_path.open("rb") as f:
                hdr = f.read(32)
                if len(hdr) >= 28:
                    db_change_counter = hdr[24:28]
        except OSError:
            pass

        wal_header: bytes | None = None
        try:
            with Path(f"{self.db_path}-wal").open("rb") as f:
                wal_header = f.read(32)
        except OSError:
            pass

        return (tuple(stats), db_change_counter, wal_header)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            self.db_path,
            timeout=15.0,
            check_same_thread=False,
            factory=_ClosingConnection,
        )
        conn.execute("PRAGMA busy_timeout = 15000")
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA synchronous = NORMAL")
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
                    is_demo INTEGER NOT NULL DEFAULT 0,
                    seat_id TEXT NOT NULL DEFAULT 'default',
                    repo TEXT NOT NULL DEFAULT '',
                    tool_result_tokens_saved INTEGER NOT NULL DEFAULT 0,
                    schema_tokens_saved INTEGER NOT NULL DEFAULT 0,
                    team TEXT NOT NULL DEFAULT 'default',
                    principal_role TEXT NOT NULL DEFAULT '',
                    identity_verified INTEGER NOT NULL DEFAULT 0,
                    backend TEXT NOT NULL DEFAULT '',
                    region TEXT NOT NULL DEFAULT '',
                    compat_fixes_json TEXT NOT NULL DEFAULT '[]',
                    loop_saved_usd REAL NOT NULL DEFAULT 0.0
                );

                CREATE TABLE IF NOT EXISTS incidents (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    meta_json TEXT NOT NULL DEFAULT '{}',
                    is_demo INTEGER NOT NULL DEFAULT 0,
                    seat_id TEXT NOT NULL DEFAULT 'default',
                    repo TEXT NOT NULL DEFAULT '',
                    team TEXT NOT NULL DEFAULT 'default'
                );

                CREATE TABLE IF NOT EXISTS sentinel_findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    seat_id TEXT NOT NULL DEFAULT 'default',
                    repo TEXT NOT NULL DEFAULT '',
                    kind TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    tool_name TEXT NOT NULL DEFAULT '',
                    summary TEXT NOT NULL,
                    evidence_json TEXT NOT NULL DEFAULT '{}',
                    is_demo INTEGER NOT NULL DEFAULT 0,
                    team TEXT NOT NULL DEFAULT 'default'
                );

                CREATE TABLE IF NOT EXISTS sentinel_verifications (
                    verification_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    target_kind TEXT NOT NULL,
                    target_id TEXT NOT NULL,
                    rounds_run INTEGER NOT NULL,
                    benign_replay_total INTEGER NOT NULL,
                    benign_false_positives INTEGER NOT NULL,
                    exploit_suite_total INTEGER NOT NULL,
                    exploit_blocked INTEGER NOT NULL,
                    token_delta_estimate INTEGER NOT NULL DEFAULT 0,
                    monthly_usd_delta REAL NOT NULL DEFAULT 0.0,
                    passed INTEGER NOT NULL DEFAULT 0,
                    receipt_token TEXT NOT NULL DEFAULT '',
                    details_json TEXT NOT NULL DEFAULT '{}'
                );

                CREATE TABLE IF NOT EXISTS flight_recorder_turns (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    seq INTEGER NOT NULL,
                    request_id INTEGER NOT NULL DEFAULT 0,
                    model TEXT NOT NULL DEFAULT '',
                    prefix_hash TEXT NOT NULL DEFAULT '',
                    policy_hash TEXT NOT NULL DEFAULT '',
                    actual_cost_usd REAL NOT NULL DEFAULT 0.0,
                    saved_usd REAL NOT NULL DEFAULT 0.0,
                    secrets_redacted INTEGER NOT NULL DEFAULT 0,
                    tools_blocked INTEGER NOT NULL DEFAULT 0,
                    breaker_action TEXT NOT NULL DEFAULT 'allow',
                    failover_reason TEXT NOT NULL DEFAULT '',
                    prev_hash TEXT NOT NULL,
                    turn_hash TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS autopilot_history (
                    event_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    action TEXT NOT NULL,
                    prev_policy_json TEXT NOT NULL,
                    new_policy_json TEXT NOT NULL,
                    blast_radius_json TEXT NOT NULL DEFAULT '{}',
                    receipt_token TEXT NOT NULL DEFAULT '',
                    rolled_back INTEGER NOT NULL DEFAULT 0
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

                CREATE TABLE IF NOT EXISTS runtime_policy (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    policy_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                """
            )
            # Keep historical pins in administrator scope and never grant them to a session.
            conn.execute("BEGIN IMMEDIATE")
            pin_cols = [r["name"] for r in conn.execute("PRAGMA table_info(tool_pins)")]
            if pin_cols and "session_id" not in pin_cols:
                conn.execute("ALTER TABLE tool_pins RENAME TO legacy_tool_pins")
                conn.execute(_TOOL_PINS_SCHEMA)
                columns = ", ".join(pin_cols)
                conn.execute(f"INSERT INTO tool_pins ({columns}) SELECT {columns} FROM legacy_tool_pins")
                conn.execute("DROP TABLE legacy_tool_pins")
            else:
                conn.execute(_TOOL_PINS_SCHEMA)
            cols = {r["name"] for r in conn.execute("PRAGMA table_info(requests)").fetchall()}
            if "budget_session" not in cols:
                conn.execute("ALTER TABLE requests ADD COLUMN budget_session TEXT")
            conn.execute(f"""CREATE INDEX IF NOT EXISTS legacy_unassigned_spend
                             ON requests(({_LEGACY_LABEL})) WHERE {_UNASSIGNED_CHARGE}""")
            conn.execute("""CREATE INDEX IF NOT EXISTS attributed_spend
                            ON requests(budget_session, actual_cost_usd) WHERE is_demo = 0""")
            if "sentinel_receipt" not in cols:
                conn.execute("ALTER TABLE requests ADD COLUMN sentinel_receipt TEXT NOT NULL DEFAULT ''")
            if "responses_telemetry_json" not in cols:
                conn.execute("ALTER TABLE requests ADD COLUMN responses_telemetry_json TEXT")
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
            if "seat_id" not in cols:
                conn.execute("ALTER TABLE requests ADD COLUMN seat_id TEXT NOT NULL DEFAULT 'default'")
            if "repo" not in cols:
                conn.execute("ALTER TABLE requests ADD COLUMN repo TEXT NOT NULL DEFAULT ''")
            if "tool_result_tokens_saved" not in cols:
                conn.execute(
                    "ALTER TABLE requests ADD COLUMN tool_result_tokens_saved INTEGER NOT NULL DEFAULT 0"
                )
            if "schema_tokens_saved" not in cols:
                conn.execute(
                    "ALTER TABLE requests ADD COLUMN schema_tokens_saved INTEGER NOT NULL DEFAULT 0"
                )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS seat_rolling_spend ON requests(seat_id, created_at) WHERE is_demo = 0"
            )
            if "team" not in cols:
                conn.execute("ALTER TABLE requests ADD COLUMN team TEXT NOT NULL DEFAULT 'default'")
            if "principal_role" not in cols:
                conn.execute("ALTER TABLE requests ADD COLUMN principal_role TEXT NOT NULL DEFAULT ''")
            if "identity_verified" not in cols:
                conn.execute("ALTER TABLE requests ADD COLUMN identity_verified INTEGER NOT NULL DEFAULT 0")
            if "backend" not in cols:
                conn.execute("ALTER TABLE requests ADD COLUMN backend TEXT NOT NULL DEFAULT ''")
            if "region" not in cols:
                conn.execute("ALTER TABLE requests ADD COLUMN region TEXT NOT NULL DEFAULT ''")
            if "compat_fixes_json" not in cols:
                conn.execute("ALTER TABLE requests ADD COLUMN compat_fixes_json TEXT NOT NULL DEFAULT '[]'")
            if "loop_saved_usd" not in cols:
                conn.execute("ALTER TABLE requests ADD COLUMN loop_saved_usd REAL NOT NULL DEFAULT 0.0")
            conn.execute(
                "CREATE INDEX IF NOT EXISTS team_rolling_spend ON requests(team, created_at) WHERE is_demo = 0"
            )
            inc_cols = {r["name"] for r in conn.execute("PRAGMA table_info(incidents)").fetchall()}
            if "seat_id" not in inc_cols:
                conn.execute("ALTER TABLE incidents ADD COLUMN seat_id TEXT NOT NULL DEFAULT 'default'")
            if "repo" not in inc_cols:
                conn.execute("ALTER TABLE incidents ADD COLUMN repo TEXT NOT NULL DEFAULT ''")
            if "team" not in inc_cols:
                conn.execute("ALTER TABLE incidents ADD COLUMN team TEXT NOT NULL DEFAULT 'default'")
            find_cols = {r["name"] for r in conn.execute("PRAGMA table_info(sentinel_findings)").fetchall()}
            if "team" not in find_cols:
                conn.execute("ALTER TABLE sentinel_findings ADD COLUMN team TEXT NOT NULL DEFAULT 'default'")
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
                    breaker_action, raw_preview, healed_preview, is_demo, seat_id, repo, sentinel_receipt, budget_session,
                    responses_telemetry_json, tool_result_tokens_saved, schema_tokens_saved,
                    team, principal_role, identity_verified, backend, region, compat_fixes_json, loop_saved_usd
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    str(record.get("seat_id") or "default").strip() or "default",
                    str(record.get("repo") or "").strip(),
                    record.get("sentinel_receipt", ""),
                    record.get("budget_session"),
                    json.dumps(record["responses_telemetry"])
                    if record.get("responses_telemetry") is not None else None,
                    int(record.get("tool_result_tokens_saved", 0)),
                    int(record.get("schema_tokens_saved", 0)),
                    str(record.get("team") or "default").strip() or "default",
                    str(record.get("principal_role") or "").strip(),
                    1 if record.get("identity_verified") else 0,
                    str(record.get("backend") or "").strip(),
                    str(record.get("region") or "").strip(),
                    json.dumps(record.get("compat_fixes", [])),
                    float(record.get("loop_saved_usd", 0.0)),
                ),
            )
            self._summary_cache = None
            self._summary_cache_sig = None
            return int(cur.lastrowid or 0)

    def record_incident(
        self,
        session_id: str,
        kind: str,
        severity: str,
        summary: str,
        meta: dict[str, Any] | None = None,
        is_demo: bool = False,
        seat_id: str = "default",
        repo: str = "",
        team: str = "default",
    ) -> int:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO incidents (created_at, session_id, kind, severity, summary, meta_json, is_demo, seat_id, repo, team)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    _utc_now(),
                    session_id,
                    kind,
                    severity,
                    summary,
                    json.dumps(meta or {}),
                    1 if is_demo else 0,
                    str(seat_id or "default").strip() or "default",
                    str(repo or "").strip(),
                    str(team or "default").strip() or "default",
                ),
            )
            self._summary_cache = None
            self._summary_cache_sig = None
            return int(cur.lastrowid or 0)

    def summary(self, *, include_demo: bool = True) -> dict[str, Any]:
        with self._lock:
            sig = self._db_file_signature()
            if (
                self._summary_cache is not None
                and self._summary_cache_sig == sig
                and include_demo in self._summary_cache
            ):
                return deepcopy(self._summary_cache[include_demo])
            if self._summary_cache_sig != sig:
                self._summary_cache = None

            where_clause = "" if include_demo else "WHERE is_demo = 0"
            with self._connect() as conn:
                row = conn.execute(
                    f"""
                    SELECT
                        COUNT(*) AS total_requests,
                        COALESCE(SUM(CASE WHEN is_demo = 0 THEN 1 ELSE 0 END), 0) AS live_requests,
                        COALESCE(SUM(CASE WHEN is_demo = 1 THEN 1 ELSE 0 END), 0) AS demo_requests,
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
                        COALESCE(SUM(tools_blocked), 0) AS tools_blocked,
                        COALESCE(SUM(tool_result_tokens_saved), 0) AS total_tool_result_tokens_saved,
                        COALESCE(SUM(schema_tokens_saved), 0) AS total_schema_tokens_saved
                    FROM requests
                    {where_clause}
                    """
                ).fetchone()
                inc_rows = conn.execute(
                    f"SELECT kind, is_demo, COUNT(*) AS c FROM incidents {where_clause} GROUP BY kind, is_demo"
                ).fetchall()

            inc_counts: dict[str, int] = {}
            live_incidents = 0
            demo_incidents = 0
            for r in inc_rows:
                kind = r["kind"]
                cnt = int(r["c"])
                inc_counts[kind] = inc_counts.get(kind, 0) + cnt
                if r["is_demo"]:
                    demo_incidents += cnt
                else:
                    live_incidents += cnt

            live_requests = int(row["live_requests"])
            demo_requests = int(row["demo_requests"])
            has_demo_data = bool(demo_requests > 0 or demo_incidents > 0)
            if has_demo_data and live_requests == 0 and live_incidents == 0:
                traffic_source = "simulated"
            elif has_demo_data:
                traffic_source = "mixed"
            elif live_requests > 0 or live_incidents > 0:
                traffic_source = "live"
            else:
                traffic_source = "empty"

            prompt_tokens = int(row["total_prompt_tokens"])
            cached_tokens = int(row["total_cached_tokens"])
            tool_result_tokens_saved = int(row["total_tool_result_tokens_saved"])
            schema_tokens_saved = int(row["total_schema_tokens_saved"])
            raw_usd = float(row["total_raw_usd"])
            saved_usd = float(row["total_saved_usd"])
            cache_hit_pct = round((cached_tokens / prompt_tokens) * 100.0, 1) if prompt_tokens else 0.0
            savings_pct = round((saved_usd / raw_usd) * 100.0, 1) if raw_usd > 0 else 0.0

            summary_payload = {
                "total_requests": int(row["total_requests"]),
                "live_requests": live_requests,
                "demo_requests": demo_requests,
                "live_incidents": live_incidents,
                "demo_incidents": demo_incidents,
                "has_demo_data": has_demo_data,
                "traffic_source": traffic_source,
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
                "total_tool_result_tokens_saved": tool_result_tokens_saved,
                "total_schema_tokens_saved": schema_tokens_saved,
                "total_context_tokens_saved": tool_result_tokens_saved + schema_tokens_saved,
                "loops_halted": inc_counts.get("loop_pivoted", 0) + inc_counts.get("breaker_tripped", 0),
                "failovers": inc_counts.get("cloud_failover_to_local", 0)
                + inc_counts.get("same_family_failover", 0),
                "incidents_by_kind": inc_counts,
            }
            post_sig = self._db_file_signature()
            if post_sig == sig:
                if self._summary_cache is None:
                    self._summary_cache = {}
                self._summary_cache[include_demo] = summary_payload
                self._summary_cache_sig = sig
            else:
                self._summary_cache = None
                self._summary_cache_sig = None
            return deepcopy(summary_payload)

    def recent_requests(self, limit: int = 50, include_demo: bool = True) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            if include_demo:
                rows = conn.execute(
                    "SELECT * FROM requests ORDER BY id DESC LIMIT ?", (limit,)
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM requests WHERE is_demo = 0 ORDER BY id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        results = []
        for r in rows:
            item = dict(r)
            item["fixes_applied"] = json.loads(item.pop("fixes_json", "[]"))
            compat_raw = item.pop("compat_fixes_json", "[]")
            try:
                item["compat_fixes"] = json.loads(compat_raw) if compat_raw else []
            except (json.JSONDecodeError, TypeError):
                item["compat_fixes"] = []
            if telemetry := item.pop("responses_telemetry_json", None):
                item["responses_telemetry"] = json.loads(telemetry)
            item["cache_miss_prevented"] = bool(item["cache_miss_prevented"])
            item["identity_verified"] = bool(item.get("identity_verified"))
            item["is_demo"] = bool(item["is_demo"])
            results.append(item)
        return results

    def recent_incidents(self, limit: int = 30, include_demo: bool = True) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            if include_demo:
                rows = conn.execute(
                    "SELECT * FROM incidents ORDER BY id DESC LIMIT ?", (limit,)
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM incidents WHERE is_demo = 0 ORDER BY id DESC LIMIT ?",
                    (limit,),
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
        s = self.summary(include_demo=False)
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
            "# HELP cachesurgeon_tool_result_tokens_saved_total Total tokens saved by compacting tool results.",
            "# TYPE cachesurgeon_tool_result_tokens_saved_total counter",
            f"cachesurgeon_tool_result_tokens_saved_total {s['total_tool_result_tokens_saved']}",
            "# HELP cachesurgeon_schema_tokens_saved_total Total tokens saved by compacting or pruning tool schemas.",
            "# TYPE cachesurgeon_schema_tokens_saved_total counter",
            f"cachesurgeon_schema_tokens_saved_total {s['total_schema_tokens_saved']}",
        ]
        return "\n".join(lines) + "\n"

    def pending_spend(self) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(f"""SELECT id, created_at, {_LEGACY_LABEL} AS session_label,
                                           seat_id, repo, actual_cost_usd
                                    FROM requests WHERE {_UNASSIGNED_CHARGE} ORDER BY id""")
            return [dict(row) for row in rows]

    def assign_legacy_spend(self, label: str, budget: str, request_ids: list[int]) -> None:
        """Assign verified rows atomically. Identical retries preserve the original charge."""
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            for row_id in set(request_ids):
                updated = conn.execute(
                    f"""UPDATE requests SET budget_session = ?
                        WHERE id = ? AND ({_LEGACY_LABEL}) = ? AND is_demo = 0 AND actual_cost_usd > 0
                          AND (budget_session IS NULL OR budget_session = ?)""",
                    (budget, row_id, label, budget),
                )
                if not updated.rowcount:
                    raise ValueError(f"Request {row_id} is ineligible or already assigned to another budget.")

    def authenticated_budget(self, label: str, budget: str) -> tuple[bool, float]:
        """Read the hold and its reconciled balance from the same SQLite snapshot."""
        with self._lock, self._connect() as conn:
            row = conn.execute(
                f"""SELECT EXISTS(SELECT 1 FROM requests WHERE ({_LEGACY_LABEL}) = ? AND {_UNASSIGNED_CHARGE}),
                           (SELECT COALESCE(SUM(actual_cost_usd), 0) FROM requests
                            WHERE budget_session = ? AND is_demo = 0)""",
                (label, budget),
            ).fetchone()
            return bool(row[0]), round(float(row[1]), 6)

    def session_spend_totals(self, limit: int = 2048) -> dict[str, float]:
        """Returns persisted non-demo USD spend totals per session for restart hydration."""
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT COALESCE(budget_session, session_id) AS budget_id, SUM(actual_cost_usd) AS total_usd
                FROM requests
                WHERE is_demo = 0
                GROUP BY COALESCE(budget_session, session_id)
                ORDER BY MAX(id) DESC
                LIMIT ?
                """,
                (max(1, int(limit)),),
            ).fetchall()
            return {
                str(r["budget_id"]): round(float(r["total_usd"] or 0.0), 6)
                for r in reversed(rows)
                if float(r["total_usd"] or 0.0) > 0.0
            }

    def session_token_totals(self, limit: int = 2048) -> dict[str, int]:
        """Returns persisted non-demo cumulative token totals per session for restart hydration."""
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT COALESCE(budget_session, session_id) AS budget_id,
                       COALESCE(SUM(prompt_tokens + completion_tokens), 0) AS total_tokens
                FROM requests
                WHERE is_demo = 0
                GROUP BY COALESCE(budget_session, session_id)
                ORDER BY MAX(id) DESC
                LIMIT ?
                """,
                (max(1, int(limit)),),
            ).fetchall()
            return {
                str(r["budget_id"]): int(r["total_tokens"] or 0)
                for r in reversed(rows)
                if int(r["total_tokens"] or 0) > 0
            }

    def session_tokens_for_budget(self, budget_session: str) -> int:
        """Returns persisted non-demo cumulative token count for one budget session."""
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT COALESCE(SUM(prompt_tokens + completion_tokens), 0) AS total_tokens
                FROM requests
                WHERE COALESCE(budget_session, session_id) = ? AND is_demo = 0
                """,
                (budget_session,),
            ).fetchone()
        return int(row["total_tokens"] or 0) if row is not None else 0

    def recent_cache_write_events(
        self,
        window_seconds: int = 300,
        limit: int = 4096,
    ) -> dict[str, list[tuple[float, int]]]:
        """Returns recent non-demo cache-write (ts, tokens) events grouped by budget principal for restart hydration."""
        window = max(1, int(window_seconds))
        row_limit = max(1, int(limit))
        cutoff = time.time() - window
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT budget_session, session_id, created_at, cache_creation_tokens
                FROM requests
                WHERE is_demo = 0
                  AND cache_creation_tokens > 0
                  AND ((julianday(created_at) - 2440587.5) * 86400.0) >= ?
                ORDER BY julianday(created_at) DESC, id DESC
                LIMIT ?
                """,
                (cutoff - 0.002, row_limit),
            ).fetchall()

        grouped: dict[str, list[tuple[float, int]]] = {}
        for row in reversed(rows):
            tokens = int(row["cache_creation_tokens"] or 0)
            if tokens <= 0:
                continue
            raw_created = row["created_at"]
            try:
                dt = datetime.fromisoformat(str(raw_created))
            except (TypeError, ValueError):
                continue
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            ts = dt.timestamp()
            if ts < cutoff:
                continue
            principal = str(row["budget_session"] or row["session_id"] or "default")
            grouped.setdefault(principal, []).append((ts, tokens))

        for items in grouped.values():
            items.sort(key=lambda item: item[0])
        return grouped

    def rolling_seat_spend(
        self,
        seat_id: str,
        *,
        hours: int = 24,
        principal_prefix: str = "",
    ) -> float:
        """Returns persisted non-demo USD spend for a seat over a rolling window."""
        cleaned_seat = (seat_id or "").strip()
        if not cleaned_seat:
            return 0.0
        cutoff = time.time() - max(1, int(hours)) * 3600.0
        sql = """
            SELECT COALESCE(SUM(actual_cost_usd), 0.0)
            FROM requests
            WHERE is_demo = 0
              AND seat_id = ?
              AND ((julianday(created_at) - 2440587.5) * 86400.0) >= ?
        """
        params: list[Any] = [cleaned_seat, cutoff]
        if principal_prefix:
            sql += " AND COALESCE(budget_session, '') LIKE ?"
            params.append(f"{principal_prefix}:%")
        with self._lock, self._connect() as conn:
            row = conn.execute(sql, tuple(params)).fetchone()
        return round(float((row[0] if row else 0.0) or 0.0), 6)

    def mcp_enforcement_totals(self) -> dict[str, int]:
        """Returns exact non-demo MCP gateway enforcement counts without row-limit truncation."""
        with self._lock, self._connect() as conn:
            blocked_row = conn.execute(
                "SELECT COUNT(*) FROM incidents WHERE is_demo = 0 AND kind = 'mcp_tool_call_blocked'"
            ).fetchone()
            turns_row = conn.execute(
                "SELECT COUNT(*) FROM requests WHERE is_demo = 0 AND provider = 'mcp_gateway'"
            ).fetchone()
        return {
            "mcp_tool_calls_blocked": int((blocked_row[0] if blocked_row else 0) or 0),
            "mcp_gateway_turns": int((turns_row[0] if turns_row else 0) or 0),
        }

    def rolling_team_spend(self, team: str, *, hours: int = 24) -> float:
        """Returns persisted non-demo USD spend for a team over a rolling window."""
        cleaned_team = (team or "").strip()
        if not cleaned_team:
            return 0.0
        cutoff = time.time() - max(1, int(hours)) * 3600.0
        sql = """
            SELECT COALESCE(SUM(actual_cost_usd), 0.0)
            FROM requests
            WHERE is_demo = 0
              AND COALESCE(NULLIF(team, ''), 'default') = ?
              AND ((julianday(created_at) - 2440587.5) * 86400.0) >= ?
        """
        with self._lock, self._connect() as conn:
            row = conn.execute(sql, (cleaned_team, cutoff)).fetchone()
        return round(float((row[0] if row else 0.0) or 0.0), 6)

    finops_chargeback_csv = staticmethod(finops_chargeback_csv)

    def finops_chargeback(
        self,
        *,
        days: int = 30,
        include_demo: bool = False,
        team: str | None = None,
        seat: str | None = None,
    ) -> dict[str, Any]:
        """Aggregates FinOps chargeback totals and breakdowns by team, seat, repo, model, and session."""
        window_days = max(1, int(days))
        cutoff_ts = time.time() - window_days * 86400.0
        clauses = ["((julianday(created_at) - 2440587.5) * 86400.0) >= ?"]
        params: list[Any] = [cutoff_ts]
        if not include_demo:
            clauses.append("is_demo = 0")
        team_filter = (team or "").strip()
        if team_filter:
            clauses.append("COALESCE(NULLIF(team, ''), 'default') = ?")
            params.append(team_filter)
        seat_filter = (seat or "").strip()
        if seat_filter:
            clauses.append("seat_id = ?")
            params.append(seat_filter)
        where_sql = " AND ".join(clauses)

        def _row_to_item(r: sqlite3.Row, key_name: str) -> dict[str, Any]:
            pt = int(r["prompt_tokens"] or 0)
            ct = int(r["cached_tokens"] or 0)
            cache_saved = float(r["cache_saved_usd"] or 0.0)
            loop_saved = float(r["blocked_loop_saved_usd"] or 0.0)
            tr_saved = int(r["tool_result_tokens_saved"] or 0)
            sc_saved = int(r["schema_tokens_saved"] or 0)
            return {
                key_name: str(r["grp"]),
                "requests": int(r["requests"] or 0),
                "prompt_tokens": pt,
                "cached_tokens": ct,
                "cache_hit_pct": round((ct / pt) * 100.0, 1) if pt else 0.0,
                "raw_cost_usd": round(float(r["raw_cost_usd"] or 0.0), 6),
                "actual_cost_usd": round(float(r["actual_cost_usd"] or 0.0), 6),
                "cache_saved_usd": round(cache_saved, 6),
                "blocked_loop_saved_usd": round(loop_saved, 6),
                "total_saved_usd": round(cache_saved + loop_saved, 6),
                "tool_result_tokens_saved": tr_saved,
                "schema_tokens_saved": sc_saved,
                "total_context_tokens_saved": tr_saved + sc_saved,
                "tools_blocked": int(r["tools_blocked"] or 0),
                "loops_halted": int(r["loops_halted"] or 0),
            }

        def _query_group(conn: sqlite3.Connection, group_expr: str, key_name: str) -> list[dict[str, Any]]:
            rows = conn.execute(
                f"""
                SELECT
                    {group_expr} AS grp,
                    COUNT(*) AS requests,
                    COALESCE(SUM(prompt_tokens), 0) AS prompt_tokens,
                    COALESCE(SUM(cached_tokens), 0) AS cached_tokens,
                    COALESCE(SUM(raw_cost_usd), 0.0) AS raw_cost_usd,
                    COALESCE(SUM(actual_cost_usd), 0.0) AS actual_cost_usd,
                    COALESCE(SUM(saved_usd), 0.0) AS cache_saved_usd,
                    COALESCE(SUM(loop_saved_usd), 0.0) AS blocked_loop_saved_usd,
                    COALESCE(SUM(tool_result_tokens_saved), 0) AS tool_result_tokens_saved,
                    COALESCE(SUM(schema_tokens_saved), 0) AS schema_tokens_saved,
                    COALESCE(SUM(tools_blocked), 0) AS tools_blocked,
                    COALESCE(SUM(CASE WHEN breaker_action IN ('pivot', 'trip') THEN 1 ELSE 0 END), 0) AS loops_halted
                FROM requests
                WHERE {where_sql}
                GROUP BY {group_expr}
                ORDER BY actual_cost_usd DESC, requests DESC
                """,
                tuple(params),
            ).fetchall()
            return [_row_to_item(r, key_name) for r in rows]

        with self._lock, self._connect() as conn:
            trow = conn.execute(
                f"""
                SELECT
                    COUNT(*) AS total_requests,
                    COALESCE(SUM(raw_cost_usd), 0.0) AS total_raw_usd,
                    COALESCE(SUM(actual_cost_usd), 0.0) AS total_actual_usd,
                    COALESCE(SUM(saved_usd), 0.0) AS total_cache_saved_usd,
                    COALESCE(SUM(loop_saved_usd), 0.0) AS total_blocked_loop_saved_usd,
                    COALESCE(SUM(tool_result_tokens_saved), 0) AS total_tool_result_tokens_saved,
                    COALESCE(SUM(schema_tokens_saved), 0) AS total_schema_tokens_saved,
                    COALESCE(SUM(tools_blocked), 0) AS total_tools_blocked,
                    COALESCE(SUM(CASE WHEN breaker_action IN ('pivot', 'trip') THEN 1 ELSE 0 END), 0) AS total_loops_halted
                FROM requests
                WHERE {where_sql}
                """,
                tuple(params),
            ).fetchone()
            by_team = _query_group(conn, "COALESCE(NULLIF(team, ''), 'default')", "team")
            by_seat = _query_group(conn, "COALESCE(NULLIF(seat_id, ''), 'default')", "seat_id")
            by_repo = _query_group(conn, "COALESCE(NULLIF(repo, ''), '(unattributed)')", "repo")
            by_model = _query_group(
                conn,
                "COALESCE(NULLIF(target_model, ''), NULLIF(original_model, ''), 'unknown')",
                "model",
            )
            by_session = _query_group(conn, "COALESCE(NULLIF(session_id, ''), 'default')", "session_id")

        # Populate live rolling 24h spend outside self._lock (non-reentrant).
        for row in by_team:
            row["rolling_24h_team_spend_usd"] = self.rolling_team_spend(row["team"], hours=24)
        for row in by_seat:
            row["rolling_24h_spend_usd"] = self.rolling_seat_spend(row["seat_id"], hours=24)

        cache_saved_total = float(trow["total_cache_saved_usd"] or 0.0)
        loop_saved_total = float(trow["total_blocked_loop_saved_usd"] or 0.0)
        tr_saved_total = int(trow["total_tool_result_tokens_saved"] or 0)
        sc_saved_total = int(trow["total_schema_tokens_saved"] or 0)
        totals = {
            "total_requests": int(trow["total_requests"] or 0),
            "total_raw_usd": round(float(trow["total_raw_usd"] or 0.0), 6),
            "total_actual_usd": round(float(trow["total_actual_usd"] or 0.0), 6),
            "total_cache_saved_usd": round(cache_saved_total, 6),
            "total_blocked_loop_saved_usd": round(loop_saved_total, 6),
            "total_saved_usd": round(cache_saved_total + loop_saved_total, 6),
            "total_tool_result_tokens_saved": tr_saved_total,
            "total_schema_tokens_saved": sc_saved_total,
            "total_context_tokens_saved": tr_saved_total + sc_saved_total,
            "total_tools_blocked": int(trow["total_tools_blocked"] or 0),
            "total_loops_halted": int(trow["total_loops_halted"] or 0),
        }
        return {
            "days": window_days,
            "include_demo": bool(include_demo),
            "cost_basis": "modeled_bundled_pricing_not_invoice",
            "filters": {"team": team_filter, "seat": seat_filter},
            "totals": totals,
            "by_team": by_team,
            "by_seat": by_seat,
            "by_repo": by_repo,
            "by_model": by_model,
            "by_session": by_session,
        }

    # --- Sentinel Persistence & Team Attribution ---

    def upsert_tool_pin(
        self,
        tool_name: str,
        canonical_hash: str,
        description_snapshot: str,
        schema_snapshot: str,
        status: str = "pinned",
        last_diff_summary: str = "",
        mutated: bool = False,
        session_id: str = "",
    ) -> None:
        now = _utc_now()
        mut_inc = 1 if mutated else 0
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO tool_pins (
                    session_id, tool_name, canonical_hash, description_snapshot, schema_snapshot,
                    status, first_seen_at, last_seen_at, mutation_count, last_diff_summary
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(session_id, tool_name) DO UPDATE SET
                    canonical_hash = excluded.canonical_hash,
                    description_snapshot = excluded.description_snapshot,
                    schema_snapshot = excluded.schema_snapshot,
                    status = excluded.status,
                    last_seen_at = excluded.last_seen_at,
                    mutation_count = tool_pins.mutation_count + ?,
                    last_diff_summary = excluded.last_diff_summary
                """,
                (
                    session_id,
                    tool_name,
                    canonical_hash,
                    description_snapshot,
                    schema_snapshot,
                    status,
                    now,
                    now,
                    mut_inc,
                    last_diff_summary,
                    mut_inc,
                ),
            )

    def get_tool_pin(self, tool_name: str, session_id: str = "") -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM tool_pins WHERE tool_name = ? AND session_id = ?",
                (tool_name, session_id),
            ).fetchone()
            return dict(row) if row is not None else None

    def quarantined_tool_names(self, session_id: str) -> frozenset[str]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT tool_name FROM tool_pins WHERE status = 'quarantined' AND session_id IN ('', ?)",
                (session_id,),
            )
            return frozenset(row["tool_name"] for row in rows)

    def list_tool_pins(self) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM tool_pins
                ORDER BY
                    CASE status WHEN 'quarantined' THEN 0 WHEN 'pinned' THEN 1 ELSE 2 END,
                    last_seen_at DESC,
                    tool_name ASC
                """
            ).fetchall()
            return [dict(r) for r in rows]

    def set_tool_pin_status(self, tool_name: str, status: str, session_id: str = "") -> bool:
        with self._lock, self._connect() as conn:
            if status == "quarantined" and not session_id:
                now = _utc_now()
                conn.execute(
                    """INSERT OR IGNORE INTO tool_pins
                       (tool_name, canonical_hash, description_snapshot, schema_snapshot,
                        status, first_seen_at, last_seen_at)
                       SELECT ?, '', '', '{}', 'quarantined', ?, ?
                       WHERE EXISTS (SELECT 1 FROM tool_pins WHERE tool_name = ?)""",
                    (tool_name, now, now, tool_name),
                )
            cur = conn.execute(
                "UPDATE tool_pins SET status = ?, last_seen_at = ? WHERE tool_name = ? AND session_id = ?",
                (status, _utc_now(), tool_name, session_id),
            )
            return cur.rowcount > 0

    def record_tool_observation(
        self,
        tool_name: str,
        schema_tokens: int = 0,
        was_called: bool = False,
        session_id: str = "",
    ) -> None:
        cleaned = (tool_name or "").strip()
        if not cleaned:
            return
        now = _utc_now()
        tokens = max(0, int(schema_tokens))
        call_inc = 1 if was_called else 0
        decl_inc = 1 if tokens > 0 else 0
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                INSERT INTO tool_pins (
                    session_id, tool_name, canonical_hash, description_snapshot, schema_snapshot,
                    status, first_seen_at, last_seen_at, mutation_count, last_diff_summary,
                    seen_calls, seen_declarations, avg_schema_tokens
                ) VALUES (?, ?, '', '', '{}', 'pinned', ?, ?, 0, '', ?, ?, ?)
                ON CONFLICT(session_id, tool_name) DO UPDATE SET
                    seen_calls = tool_pins.seen_calls + excluded.seen_calls,
                    seen_declarations = tool_pins.seen_declarations + excluded.seen_declarations,
                    avg_schema_tokens = CASE
                        WHEN excluded.seen_declarations > 0 THEN CAST(
                            ROUND(
                                ((tool_pins.avg_schema_tokens * tool_pins.seen_declarations) + excluded.avg_schema_tokens) * 1.0
                                / (tool_pins.seen_declarations + excluded.seen_declarations)
                            ) AS INTEGER
                        )
                        ELSE tool_pins.avg_schema_tokens
                    END,
                    last_seen_at = excluded.last_seen_at
                """,
                (session_id, cleaned, now, now, call_inc, decl_inc, tokens),
            )

    def record_sentinel_finding(self, finding: dict[str, Any]) -> int:
        evidence_raw = finding.get("evidence_json")
        if evidence_raw is None:
            evidence_raw = json.dumps(finding.get("evidence", {}), ensure_ascii=False)
        elif not isinstance(evidence_raw, str):
            evidence_raw = json.dumps(evidence_raw, ensure_ascii=False)
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO sentinel_findings (
                    created_at, session_id, seat_id, repo, kind, severity,
                    tool_name, summary, evidence_json, is_demo, team
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    finding.get("created_at") or _utc_now(),
                    str(finding.get("session_id") or "default"),
                    str(finding.get("seat_id") or "default").strip() or "default",
                    str(finding.get("repo") or "").strip(),
                    str(finding.get("kind") or "sentinel_alert"),
                    str(finding.get("severity") or "medium"),
                    str(finding.get("tool_name") or ""),
                    str(finding.get("summary") or ""),
                    evidence_raw,
                    1 if finding.get("is_demo") else 0,
                    str(finding.get("team") or "default").strip() or "default",
                ),
            )
            return int(cur.lastrowid or 0)

    @staticmethod
    def latest_provider_event(db_path: Path, request_id: str | None = None) -> dict[str, Any] | None:
        if not db_path.is_file():
            return None
        with closing(sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True)) as conn:
            row = conn.execute(
                """SELECT evidence_json FROM sentinel_findings
                   WHERE kind = 'anthropic_provider_event'
                     AND (? IS NULL OR json_extract(evidence_json, '$.claims.provider_request_id') = ?)
                   ORDER BY id DESC LIMIT 1""", (request_id, request_id),
            ).fetchone()
            return json.loads(row[0]) if row else None

    def list_sentinel_findings(
        self,
        limit: int = 100,
        session_id: str | None = None,
        include_demo: bool = True,
    ) -> list[dict[str, Any]]:
        capped = max(1, int(limit))
        clauses: list[str] = []
        params: list[Any] = []
        if session_id is not None:
            clauses.append("session_id = ?")
            params.append(session_id)
        if not include_demo:
            clauses.append("is_demo = 0")
        where_sql = f"WHERE {' AND '.join(clauses)} " if clauses else ""
        params.append(capped)
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM sentinel_findings {where_sql}ORDER BY id DESC LIMIT ?",
                tuple(params),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            try:
                item["evidence"] = json.loads(item.pop("evidence_json", "{}"))
            except json.JSONDecodeError:
                item["evidence"] = {}
            item["is_demo"] = bool(item["is_demo"])
            out.append(item)
        return out

    def record_sentinel_verification(self, record: dict[str, Any]) -> None:
        details_raw = record.get("details_json")
        if details_raw is None:
            details_raw = json.dumps(record.get("details", {}), ensure_ascii=False)
        elif not isinstance(details_raw, str):
            details_raw = json.dumps(details_raw, ensure_ascii=False)
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO sentinel_verifications (
                    verification_id, created_at, target_kind, target_id,
                    rounds_run, benign_replay_total, benign_false_positives,
                    exploit_suite_total, exploit_blocked,
                    token_delta_estimate, monthly_usd_delta,
                    passed, receipt_token, details_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(record.get("verification_id") or f"ver-{uuid4().hex[:12]}"),
                    record.get("created_at") or _utc_now(),
                    str(record.get("target_kind") or "full_audit"),
                    str(record.get("target_id") or "sentinel"),
                    int(record.get("rounds_run", 1)),
                    int(record.get("benign_replay_total", 0)),
                    int(record.get("benign_false_positives", 0)),
                    int(record.get("exploit_suite_total", 0)),
                    int(record.get("exploit_blocked", 0)),
                    int(record.get("token_delta_estimate", 0)),
                    float(record.get("monthly_usd_delta", 0.0)),
                    1 if record.get("passed") else 0,
                    str(record.get("receipt_token") or ""),
                    details_raw,
                ),
            )

    def list_sentinel_verifications(self, limit: int = 25) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM sentinel_verifications ORDER BY created_at DESC LIMIT ?",
                (max(1, int(limit)),),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            try:
                item["details"] = json.loads(item.pop("details_json", "{}"))
            except json.JSONDecodeError:
                item["details"] = {}
            item["passed"] = bool(item["passed"])
            out.append(item)
        return out

    def seat_repo_attribution(self, days: int = 30, include_demo: bool = True) -> dict[str, Any]:
        """Aggregates spend, cache hit rate, loops, and security incidents by seat and repo."""
        window_days = max(1, int(days))
        cutoff = (datetime.now(timezone.utc) - timedelta(days=window_days)).isoformat()
        demo_filter = "" if include_demo else " AND is_demo = 0"
        with self._lock, self._connect() as conn:
            seat_rows = conn.execute(
                f"""
                SELECT
                    seat_id,
                    COUNT(*) AS requests,
                    COALESCE(SUM(prompt_tokens), 0) AS prompt_tokens,
                    COALESCE(SUM(cached_tokens), 0) AS cached_tokens,
                    COALESCE(SUM(actual_cost_usd), 0.0) AS actual_cost_usd,
                    COALESCE(SUM(saved_usd), 0.0) AS saved_usd,
                    COALESCE(SUM(CASE WHEN breaker_action IN ('pivot', 'trip') THEN 1 ELSE 0 END), 0) AS loops
                FROM requests
                WHERE created_at >= ?{demo_filter}
                GROUP BY seat_id
                ORDER BY actual_cost_usd DESC, requests DESC
                """,
                (cutoff,),
            ).fetchall()
            seat_inc_rows = conn.execute(
                f"SELECT seat_id, COUNT(*) AS c FROM incidents WHERE created_at >= ?{demo_filter} GROUP BY seat_id",
                (cutoff,),
            ).fetchall()
            seat_find_rows = conn.execute(
                f"SELECT seat_id, COUNT(*) AS c FROM sentinel_findings WHERE created_at >= ?{demo_filter} GROUP BY seat_id",
                (cutoff,),
            ).fetchall()

            repo_rows = conn.execute(
                f"""
                SELECT
                    repo,
                    COUNT(*) AS requests,
                    COALESCE(SUM(prompt_tokens), 0) AS prompt_tokens,
                    COALESCE(SUM(cached_tokens), 0) AS cached_tokens,
                    COALESCE(SUM(actual_cost_usd), 0.0) AS actual_cost_usd,
                    COALESCE(SUM(saved_usd), 0.0) AS saved_usd,
                    COALESCE(SUM(CASE WHEN breaker_action IN ('pivot', 'trip') THEN 1 ELSE 0 END), 0) AS loops
                FROM requests
                WHERE created_at >= ?{demo_filter}
                GROUP BY repo
                ORDER BY actual_cost_usd DESC, requests DESC
                """,
                (cutoff,),
            ).fetchall()
            repo_inc_rows = conn.execute(
                f"SELECT repo, COUNT(*) AS c FROM incidents WHERE created_at >= ?{demo_filter} GROUP BY repo",
                (cutoff,),
            ).fetchall()
            repo_find_rows = conn.execute(
                f"SELECT repo, COUNT(*) AS c FROM sentinel_findings WHERE created_at >= ?{demo_filter} GROUP BY repo",
                (cutoff,),
            ).fetchall()

        seat_inc = {str(r["seat_id"]): int(r["c"]) for r in seat_inc_rows}
        seat_find = {str(r["seat_id"]): int(r["c"]) for r in seat_find_rows}
        repo_inc = {str(r["repo"]): int(r["c"]) for r in repo_inc_rows}
        repo_find = {str(r["repo"]): int(r["c"]) for r in repo_find_rows}

        by_seat: list[dict[str, Any]] = []
        for r in seat_rows:
            sid = str(r["seat_id"] or "default")
            pt = int(r["prompt_tokens"] or 0)
            ct = int(r["cached_tokens"] or 0)
            by_seat.append(
                {
                    "seat_id": sid,
                    "requests": int(r["requests"] or 0),
                    "prompt_tokens": pt,
                    "cached_tokens": ct,
                    "cache_hit_pct": round((ct / pt) * 100.0, 1) if pt else 0.0,
                    "actual_cost_usd": round(float(r["actual_cost_usd"] or 0.0), 4),
                    "saved_usd": round(float(r["saved_usd"] or 0.0), 4),
                    "loops": int(r["loops"] or 0),
                    "incidents": seat_inc.get(sid, 0),
                    "sentinel_findings": seat_find.get(sid, 0),
                }
            )

        by_repo: list[dict[str, Any]] = []
        for r in repo_rows:
            raw_repo = str(r["repo"] or "")
            pt = int(r["prompt_tokens"] or 0)
            ct = int(r["cached_tokens"] or 0)
            by_repo.append(
                {
                    "repo": raw_repo or "(unattributed)",
                    "requests": int(r["requests"] or 0),
                    "prompt_tokens": pt,
                    "cached_tokens": ct,
                    "cache_hit_pct": round((ct / pt) * 100.0, 1) if pt else 0.0,
                    "actual_cost_usd": round(float(r["actual_cost_usd"] or 0.0), 4),
                    "saved_usd": round(float(r["saved_usd"] or 0.0), 4),
                    "loops": int(r["loops"] or 0),
                    "incidents": repo_inc.get(raw_repo, 0),
                    "sentinel_findings": repo_find.get(raw_repo, 0),
                }
            )

        return {
            "days": window_days,
            "by_seat": by_seat,
            "by_repo": by_repo,
        }

    def append_flight_turn_atomic(
        self,
        session_id: str,
        build_record: Any,
    ) -> dict[str, Any]:
        """Atomically reads previous turn hash, builds the next Merkle link, and inserts under BEGIN IMMEDIATE."""
        with self._lock:
            conn = self._connect()
            conn.isolation_level = None
            try:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    "SELECT seq, turn_hash FROM flight_recorder_turns WHERE session_id = ? ORDER BY seq DESC, id DESC LIMIT 1",
                    (session_id,),
                ).fetchone()
                prev_hash = str(row["turn_hash"]) if row is not None else ("0" * 64)
                next_seq = (int(row["seq"]) + 1) if row is not None else 1
                rec = build_record(prev_hash, next_seq)
                conn.execute(
                    """
                    INSERT INTO flight_recorder_turns (
                        created_at, session_id, seq, request_id, model, prefix_hash,
                        policy_hash, actual_cost_usd, saved_usd, secrets_redacted,
                        tools_blocked, breaker_action, failover_reason, prev_hash, turn_hash
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        rec.get("created_at") or _utc_now(),
                        str(rec.get("session_id") or "default"),
                        int(rec.get("seq") or next_seq),
                        int(rec.get("request_id") or 0),
                        str(rec.get("model") or ""),
                        str(rec.get("prefix_hash") or ""),
                        str(rec.get("policy_hash") or ""),
                        float(rec.get("actual_cost_usd") or 0.0),
                        float(rec.get("saved_usd") or 0.0),
                        int(rec.get("secrets_redacted") or 0),
                        int(rec.get("tools_blocked") or 0),
                        str(rec.get("breaker_action") or "allow"),
                        str(rec.get("failover_reason") or ""),
                        str(rec.get("prev_hash") or prev_hash),
                        str(rec.get("turn_hash") or ""),
                    ),
                )
                conn.execute("COMMIT")
                return rec
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except Exception:
                    pass
                raise
            finally:
                conn.close()

    def record_flight_turn(self, rec: dict[str, Any]) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO flight_recorder_turns (
                    created_at, session_id, seq, request_id, model, prefix_hash,
                    policy_hash, actual_cost_usd, saved_usd, secrets_redacted,
                    tools_blocked, breaker_action, failover_reason, prev_hash, turn_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec.get("created_at") or _utc_now(),
                    str(rec.get("session_id") or "default"),
                    int(rec.get("seq") or 1),
                    int(rec.get("request_id") or 0),
                    str(rec.get("model") or ""),
                    str(rec.get("prefix_hash") or ""),
                    str(rec.get("policy_hash") or ""),
                    float(rec.get("actual_cost_usd") or 0.0),
                    float(rec.get("saved_usd") or 0.0),
                    int(rec.get("secrets_redacted") or 0),
                    int(rec.get("tools_blocked") or 0),
                    str(rec.get("breaker_action") or "allow"),
                    str(rec.get("failover_reason") or ""),
                    str(rec.get("prev_hash") or ""),
                    str(rec.get("turn_hash") or ""),
                ),
            )

    def latest_flight_turn(self, session_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM flight_recorder_turns WHERE session_id = ? ORDER BY seq DESC, id DESC LIMIT 1",
                (session_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def list_flight_turns(self, session_id: str) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM flight_recorder_turns WHERE session_id = ? ORDER BY seq ASC, id ASC",
                (session_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def record_autopilot_event(self, rec: dict[str, Any]) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO autopilot_history (
                    event_id, created_at, action, prev_policy_json,
                    new_policy_json, blast_radius_json, receipt_token, rolled_back
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(rec["event_id"]),
                    rec.get("created_at") or _utc_now(),
                    str(rec.get("action") or "auto_hardened"),
                    str(rec.get("prev_policy_json") or "{}"),
                    str(rec.get("new_policy_json") or "{}"),
                    str(rec.get("blast_radius_json") or "{}"),
                    str(rec.get("receipt_token") or ""),
                    int(rec.get("rolled_back") or 0),
                ),
            )

    def latest_active_autopilot_event(self) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM autopilot_history WHERE rolled_back = 0 ORDER BY created_at DESC LIMIT 1"
            ).fetchone()
        return dict(row) if row is not None else None

    def mark_autopilot_rolled_back(self, event_id: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE autopilot_history SET rolled_back = 1 WHERE event_id = ?",
                (event_id,),
            )

    def get_active_policy(self) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT policy_json FROM runtime_policy WHERE id = 1"
            ).fetchone()
        if row is None:
            return None
        try:
            parsed = json.loads(row["policy_json"])
        except (json.JSONDecodeError, TypeError):
            return None
        return parsed if isinstance(parsed, dict) else None

    def save_active_policy(self, policy_dict: dict[str, Any]) -> None:
        payload = json.dumps(policy_dict, sort_keys=True)
        now = _utc_now()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO runtime_policy (id, policy_json, updated_at)
                VALUES (1, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    policy_json = excluded.policy_json,
                    updated_at = excluded.updated_at
                """,
                (payload, now),
            )

    def clear_all(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM requests")
            conn.execute("DELETE FROM incidents")
            conn.execute("DELETE FROM tool_pins")
            conn.execute("DELETE FROM sentinel_findings")
            conn.execute("DELETE FROM sentinel_verifications")
            conn.execute("DELETE FROM flight_recorder_turns")
            conn.execute("DELETE FROM autopilot_history")
            self._summary_cache = None
            self._summary_cache_sig = None
