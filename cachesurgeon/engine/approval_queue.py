"""Async Human-in-the-Loop approval queue for gated tool-call firewall decisions.

Fail-closed by design: timeouts and resets always deny execution. Callers pass
un-rehydrated previews so plaintext secrets are never stored in approval history.
"""

from __future__ import annotations

import asyncio
import copy
import threading
import uuid
from collections import deque
from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from typing import Any


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class ApprovalRecord:
    approval_id: str
    session_id: str
    seat_id: str
    repo: str
    tool_name: str
    rule: str
    severity: str
    preview: str
    created_at: str
    expires_at: str
    status: str = "pending"
    decided_at: str | None = None
    decided_by: str | None = None
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class ApprovalQueue:
    """Thread- and async-safe bounded approval queue with fail-closed timeout semantics."""

    def __init__(
        self,
        *,
        max_history: int = 200,
        on_change: Callable[[str, dict[str, Any]], None] | None = None,
    ) -> None:
        self._max_history = max(1, int(max_history))
        self._on_change = on_change
        self._lock = threading.RLock()
        self._records: dict[str, ApprovalRecord] = {}
        self._history: deque[str] = deque()
        self._pending: dict[str, tuple[asyncio.Event, asyncio.AbstractEventLoop]] = {}

    def _emit_change(self, event: str, payload: dict[str, Any]) -> None:
        cb = self._on_change
        if cb is None:
            return
        try:
            cb(event, payload)
        except Exception:
            pass

    @staticmethod
    def _signal_waiter(waiter: tuple[asyncio.Event, asyncio.AbstractEventLoop]) -> None:
        ev, loop = waiter
        try:
            current_loop = asyncio.get_running_loop()
        except RuntimeError:
            current_loop = None
        if current_loop is loop:
            ev.set()
        elif loop.is_running() and not loop.is_closed():
            loop.call_soon_threadsafe(ev.set)
        else:
            ev.set()

    def _evict_if_needed(self) -> None:
        while len(self._history) > self._max_history:
            evicted = False
            for aid in list(self._history):
                rec = self._records.get(aid)
                if rec is None or rec.status != "pending":
                    self._history.remove(aid)
                    self._records.pop(aid, None)
                    evicted = True
                    break
            if not evicted:
                oldest = self._history.popleft()
                self._records.pop(oldest, None)

    async def request_approval(
        self,
        *,
        session_id: str,
        seat_id: str,
        repo: str,
        tool_name: str,
        rule: str,
        severity: str,
        preview: str,
        timeout_seconds: float,
    ) -> tuple[bool, ApprovalRecord]:
        timeout = max(0.05, float(timeout_seconds))
        now = datetime.now(timezone.utc)
        expires = now + timedelta(seconds=timeout)
        approval_id = f"apr_{uuid.uuid4().hex[:12]}"
        rec = ApprovalRecord(
            approval_id=approval_id,
            session_id=session_id,
            seat_id=seat_id,
            repo=repo,
            tool_name=tool_name,
            rule=rule,
            severity=severity,
            preview=str(preview)[:160],
            created_at=now.isoformat(),
            expires_at=expires.isoformat(),
            status="pending",
        )
        ev = asyncio.Event()
        loop = asyncio.get_running_loop()

        with self._lock:
            self._records[approval_id] = rec
            self._history.append(approval_id)
            self._pending[approval_id] = (ev, loop)
            self._evict_if_needed()
            snap = rec.to_dict()

        self._emit_change("approval_requested", snap)

        try:
            await asyncio.wait_for(ev.wait(), timeout=timeout)
        except asyncio.TimeoutError:
            timed_out_snap: dict[str, Any] | None = None
            with self._lock:
                if rec.status == "pending":
                    rec.status = "timed_out"
                    rec.reason = "approval_timeout_fail_closed"
                    rec.decided_at = _utc_now()
                    timed_out_snap = rec.to_dict()
                result = copy.copy(rec)
            if timed_out_snap is not None:
                self._emit_change("approval_timed_out", timed_out_snap)
                return False, result
            return result.status == "approved", result
        except asyncio.CancelledError:
            cancelled_snap: dict[str, Any] | None = None
            with self._lock:
                if rec.status == "pending":
                    rec.status = "denied"
                    rec.reason = "request_cancelled"
                    rec.decided_at = _utc_now()
                    cancelled_snap = rec.to_dict()
            if cancelled_snap is not None:
                self._emit_change("approval_denied", cancelled_snap)
            raise
        finally:
            with self._lock:
                self._pending.pop(approval_id, None)

        with self._lock:
            result = copy.copy(rec)
        return result.status == "approved", result

    def decide(
        self,
        approval_id: str,
        *,
        approved: bool,
        actor: str = "admin",
        reason: str = "",
    ) -> tuple[str, ApprovalRecord | None]:
        with self._lock:
            rec = self._records.get(approval_id)
            if rec is None:
                return "not_found", None
            if rec.status != "pending":
                return "already_decided", copy.copy(rec)
            rec.status = "approved" if approved else "denied"
            rec.decided_at = _utc_now()
            rec.decided_by = actor
            rec.reason = reason
            waiter = self._pending.pop(approval_id, None)
            snap = rec.to_dict()
            result = copy.copy(rec)

        if waiter is not None:
            self._signal_waiter(waiter)

        event = "approval_approved" if approved else "approval_denied"
        self._emit_change(event, snap)
        return "ok", result

    def list_approvals(self, *, status: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            ordered = [self._records[aid] for aid in reversed(self._history) if aid in self._records]
            if status is not None:
                ordered = [rec for rec in ordered if rec.status == status]
            pending = [rec.to_dict() for rec in ordered if rec.status == "pending"]
            settled = [rec.to_dict() for rec in ordered if rec.status != "pending"]
            return pending + settled

    def pending_count(self) -> int:
        with self._lock:
            return sum(1 for rec in self._records.values() if rec.status == "pending")

    def clear(self) -> None:
        waiters: list[tuple[asyncio.Event, asyncio.AbstractEventLoop]] = []
        denied_snaps: list[dict[str, Any]] = []
        now_iso = _utc_now()
        with self._lock:
            for aid, waiter in list(self._pending.items()):
                rec = self._records.get(aid)
                if rec is not None and rec.status == "pending":
                    rec.status = "denied"
                    rec.reason = "queue_reset"
                    rec.decided_at = now_iso
                    denied_snaps.append(rec.to_dict())
                waiters.append(waiter)
            self._pending.clear()
            self._records.clear()
            self._history.clear()

        for waiter in waiters:
            self._signal_waiter(waiter)
        for snap in denied_snaps:
            self._emit_change("approval_denied", snap)
