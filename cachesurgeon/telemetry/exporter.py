"""Enterprise OTLP/HTTP and HMAC-signed SIEM telemetry exporter for CacheSurgeon."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import secrets
import threading
import time
from collections import deque
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any

import httpx

from cachesurgeon.engine.secret_vault import _VAULT_TOKEN_RE, _resolve_rules

logger = logging.getLogger("cachesurgeon.telemetry")

_SEVERITY_TO_OTLP: dict[str, tuple[int, str]] = {
    "debug": (5, "DEBUG"),
    "info": (9, "INFO"),
    "low": (9, "INFO"),
    "warn": (13, "WARN"),
    "warning": (13, "WARN"),
    "medium": (13, "WARN"),
    "error": (17, "ERROR"),
    "high": (17, "ERROR"),
    "critical": (21, "FATAL"),
    "fatal": (21, "FATAL"),
}

_SEVERITY_TO_DATADOG: dict[str, str] = {
    "debug": "debug",
    "info": "info",
    "low": "info",
    "warn": "warn",
    "warning": "warn",
    "medium": "warn",
    "error": "error",
    "high": "error",
    "critical": "critical",
    "fatal": "critical",
}


def _scrub_string(text: str) -> str:
    """Permanently redacts secrets and PII from a telemetry string without truncation."""
    if not text:
        return text
    rules, _, use_min_len = _resolve_rules(redact_pii=True)
    if use_min_len and len(text) < 6:
        return text
    scrubbed = text
    for category, pattern, prefilter in rules:
        if prefilter is not None and not prefilter(scrubbed):
            continue
        if pattern.search(scrubbed):
            tag = f"[REDACTED:{category.upper()}]"

            def _replace(match: Any, _tag: str = tag) -> str:
                raw = match.group(0)
                if _VAULT_TOKEN_RE.fullmatch(raw):
                    return raw
                return _tag

            scrubbed = pattern.sub(_replace, scrubbed)
    return scrubbed


def scrub_telemetry_data(value: Any) -> Any:
    """Recursively redacts secrets and PII across telemetry structures without truncating normal text."""
    if isinstance(value, str):
        return _scrub_string(value)
    if isinstance(value, dict):
        return {
            (_scrub_string(k) if isinstance(k, str) else k): scrub_telemetry_data(v)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [scrub_telemetry_data(item) for item in value]
    if isinstance(value, tuple):
        return tuple(scrub_telemetry_data(item) for item in value)
    return value


def sign_siem_payload(
    body_bytes: bytes,
    secret: str,
    timestamp: int | None = None,
) -> tuple[str, str]:
    """Signs raw webhook JSON bytes using HMAC-SHA256 over ``{ts}.{body_bytes}``.

    Returns ``(ts_str, f"t={ts_str},v1={hmac_sha256_hex}")``.
    """
    ts_str = str(int(time.time()) if timestamp is None else int(timestamp))
    signing_input = f"{ts_str}.".encode("utf-8") + body_bytes
    digest = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).hexdigest()
    return ts_str, f"t={ts_str},v1={digest}"


def verify_siem_signature(
    body_bytes: bytes,
    secret: str,
    sig_header: str,
    *,
    max_age_seconds: int = 300,
    now_ts: int | None = None,
) -> bool:
    """Verifies a SIEM webhook HMAC-SHA256 signature header with constant-time compare and replay check."""
    if not secret or not sig_header or not isinstance(sig_header, str):
        return False
    ts_str: str | None = None
    candidates: list[str] = []
    for part in sig_header.split(","):
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        key = k.strip()
        val = v.strip()
        if key == "t":
            if ts_str is not None:
                return False
            ts_str = val
        elif key == "v1" and val:
            candidates.append(val)
    if ts_str is None or not candidates:
        return False
    if not ts_str.isdigit():
        return False
    try:
        ts_val = int(ts_str)
    except ValueError:
        return False
    now_val = int(time.time()) if now_ts is None else int(now_ts)
    if max_age_seconds >= 0 and abs(now_val - ts_val) > max_age_seconds:
        return False
    _, expected_header = sign_siem_payload(body_bytes, secret, timestamp=ts_val)
    expected_v1 = expected_header.split("v1=", 1)[1]
    matched = False
    for cand in candidates:
        if hmac.compare_digest(cand.lower(), expected_v1):
            matched = True
    return matched


def _event_timestamp(event: Mapping[str, Any]) -> float:
    raw = event.get("timestamp")
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        return float(raw)
    return time.time()


def _to_otlp_any_value(value: Any) -> dict[str, Any]:
    if isinstance(value, bool):
        return {"boolValue": value}
    if isinstance(value, int):
        return {"intValue": str(value)}
    if isinstance(value, float):
        return {"doubleValue": value}
    if isinstance(value, str):
        return {"stringValue": value}
    if value is None:
        return {"stringValue": ""}
    if isinstance(value, (list, tuple)):
        return {"arrayValue": {"values": [_to_otlp_any_value(item) for item in value]}}
    if isinstance(value, Mapping):
        return {"kvlistValue": {"values": _to_otlp_attributes(value)}}
    return {"stringValue": str(value)}


def _to_otlp_attributes(mapping: Mapping[str, Any]) -> list[dict[str, Any]]:
    return [{"key": str(k), "value": _to_otlp_any_value(v)} for k, v in mapping.items()]


def build_otlp_trace_payload(
    event: dict[str, Any],
    service_name: str = "cachesurgeon",
) -> dict[str, Any]:
    """Builds a standard OTLP/HTTP JSON ``resourceSpans`` payload for a telemetry event."""
    safe_event = scrub_telemetry_data(event)
    ts = _event_timestamp(safe_event)
    time_ns = str(int(ts * 1_000_000_000))
    span_name = str(safe_event.get("event_type") or safe_event.get("kind") or "cachesurgeon.request")
    severity = str(safe_event.get("severity") or "").lower()
    breaker_action = str(safe_event.get("breaker_action") or "").lower()
    is_error = severity in ("high", "critical", "error", "fatal") or breaker_action in ("trip", "block")
    span: dict[str, Any] = {
        "traceId": secrets.token_hex(16),
        "spanId": secrets.token_hex(8),
        "name": span_name,
        "kind": 1,
        "startTimeUnixNano": time_ns,
        "endTimeUnixNano": time_ns,
        "attributes": _to_otlp_attributes(safe_event),
        "status": {"code": 2 if is_error else 1},
    }
    return {
        "resourceSpans": [
            {
                "resource": {
                    "attributes": [
                        {"key": "service.name", "value": {"stringValue": service_name}},
                    ]
                },
                "scopeSpans": [
                    {
                        "scope": {"name": "cachesurgeon.telemetry"},
                        "spans": [span],
                    }
                ],
            }
        ]
    }


def build_otlp_log_payload(
    event: dict[str, Any],
    service_name: str = "cachesurgeon",
) -> dict[str, Any]:
    """Builds a standard OTLP/HTTP JSON ``resourceLogs`` payload for a telemetry event."""
    safe_event = scrub_telemetry_data(event)
    ts = _event_timestamp(safe_event)
    time_ns = str(int(ts * 1_000_000_000))
    sev_key = str(safe_event.get("severity") or "info").lower()
    sev_num, sev_text = _SEVERITY_TO_OTLP.get(sev_key, (9, "INFO"))
    body_text = str(safe_event.get("summary") or safe_event.get("event_type") or "cachesurgeon.event")
    log_record: dict[str, Any] = {
        "timeUnixNano": time_ns,
        "observedTimeUnixNano": time_ns,
        "severityNumber": sev_num,
        "severityText": sev_text,
        "body": {"stringValue": body_text},
        "attributes": _to_otlp_attributes(safe_event),
    }
    return {
        "resourceLogs": [
            {
                "resource": {
                    "attributes": [
                        {"key": "service.name", "value": {"stringValue": service_name}},
                    ]
                },
                "scopeLogs": [
                    {
                        "scope": {"name": "cachesurgeon.telemetry"},
                        "logRecords": [log_record],
                    }
                ],
            }
        ]
    }


def format_siem_payload(event: dict[str, Any], fmt: str = "generic") -> dict[str, Any]:
    """Formats a scrubbed event dict for generic JSON, Splunk HEC, Datadog Logs, or Microsoft Sentinel."""
    safe_event = scrub_telemetry_data(event)
    ts = _event_timestamp(safe_event)
    normalized_fmt = (fmt or "generic").strip().lower()

    if normalized_fmt == "splunk":
        return {
            "time": ts,
            "sourcetype": "cachesurgeon:event",
            "event": safe_event,
        }
    if normalized_fmt == "datadog":
        sev_key = str(safe_event.get("severity") or "info").lower()
        dd_status = _SEVERITY_TO_DATADOG.get(sev_key, "info")
        message = str(safe_event.get("summary") or safe_event.get("event_type") or "cachesurgeon.event")
        return {
            **safe_event,
            "ddsource": "cachesurgeon",
            "service": "cachesurgeon",
            "status": dd_status,
            "message": message,
        }
    if normalized_fmt == "sentinel":
        iso_ts = datetime.fromtimestamp(ts, tz=timezone.utc).isoformat().replace("+00:00", "Z")
        return {
            **safe_event,
            "TimeGenerated": iso_ts,
            "Source": "CacheSurgeon",
        }
    return dict(safe_event)


def _resolve_otlp_signal_url(endpoint: str, signal: str) -> str:
    base = endpoint.strip().rstrip("/")
    suffix = "/v1/logs" if signal == "logs" else "/v1/traces"
    other = "/v1/traces" if signal == "logs" else "/v1/logs"
    if base.endswith(suffix):
        return base
    if base.endswith(other):
        return base[: -len(other)] + suffix
    return f"{base}{suffix}"


class EnterpriseTelemetryExporter:
    """Strictly fail-open async exporter for OTLP/HTTP JSON and HMAC-signed SIEM webhooks."""

    def __init__(
        self,
        otlp_endpoint: str = "",
        otlp_headers: Mapping[str, str] | None = None,
        siem_webhook_url: str = "",
        siem_webhook_secret: str = "",
        siem_format: str = "generic",
        max_queue_size: int = 1024,
        timeout_seconds: float = 3.0,
        client: httpx.AsyncClient | None = None,
        service_name: str = "cachesurgeon",
    ) -> None:
        self._otlp_endpoint = (otlp_endpoint or "").strip()
        self._otlp_headers = dict(otlp_headers) if otlp_headers else {}
        self._siem_webhook_url = (siem_webhook_url or "").strip()
        self._siem_webhook_secret = siem_webhook_secret or ""
        self._siem_format = (siem_format or "generic").strip().lower()
        self._max_queue_size = max(1, int(max_queue_size))
        self._timeout_seconds = max(0.1, float(timeout_seconds))
        self._injected_client = client
        self._client: httpx.AsyncClient | None = client
        self._owns_client = False
        self._service_name = service_name or "cachesurgeon"

        self._dropped_count = 0
        self._failed_count = 0
        self._exported_count = 0
        self._counter_lock = threading.Lock()

        self._pending_lock = threading.Lock()
        self._pending: deque[tuple[str, dict[str, Any]]] = deque()
        self._queue: asyncio.Queue[tuple[str, dict[str, Any]]] | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._worker_task: asyncio.Task[None] | None = None
        self._closed = False

    @property
    def enabled(self) -> bool:
        return bool(self._otlp_endpoint or self._siem_webhook_url)

    @property
    def dropped_count(self) -> int:
        with self._counter_lock:
            return self._dropped_count

    @property
    def failed_count(self) -> int:
        with self._counter_lock:
            return self._failed_count

    @property
    def exported_count(self) -> int:
        with self._counter_lock:
            return self._exported_count

    def _inc_dropped(self) -> None:
        with self._counter_lock:
            self._dropped_count += 1

    def _inc_failed(self) -> None:
        with self._counter_lock:
            self._failed_count += 1

    def _inc_exported(self) -> None:
        with self._counter_lock:
            self._exported_count += 1

    def _put_queue_nowait(self, item: tuple[str, dict[str, Any]]) -> bool:
        queue = self._queue
        if queue is None or self._closed:
            self._inc_dropped()
            return False
        try:
            queue.put_nowait(item)
            return True
        except asyncio.QueueFull:
            self._inc_dropped()
            return False

    def _enqueue(self, kind: str, event: dict[str, Any]) -> bool:
        if not self.enabled or self._closed:
            return False
        try:
            scrubbed = scrub_telemetry_data(event)
            item = (kind, scrubbed)
            loop = self._loop
            queue = self._queue
            if loop is not None and queue is not None and not loop.is_closed():
                try:
                    running = asyncio.get_running_loop()
                except RuntimeError:
                    running = None
                if running is loop:
                    return self._put_queue_nowait(item)
                try:
                    loop.call_soon_threadsafe(self._put_queue_nowait, item)
                    return True
                except RuntimeError:
                    pass
            with self._pending_lock:
                if len(self._pending) >= self._max_queue_size:
                    self._inc_dropped()
                    return False
                self._pending.append(item)
                return True
        except Exception as exc:  # pragma: no cover - defensive fail-open
            logger.debug("Telemetry enqueue failed (fail-open): %s", exc)
            self._inc_dropped()
            return False

    def emit_security_event(
        self,
        event_type: str,
        *,
        severity: str = "medium",
        session_id: str = "",
        seat_id: str = "default",
        team: str = "default",
        role: str = "",
        repo: str = "",
        summary: str = "",
        policy_hash: str = "",
        custom_policy_hash: str = "",
        tool_result_tokens_saved: int = 0,
        schema_tokens_saved: int = 0,
        rolling_seat_spend_usd: float = 0.0,
        details: dict[str, Any] | None = None,
    ) -> bool:
        """Non-blocking, fail-open security event emission (scrubbed before enqueue)."""
        if not self.enabled:
            return False
        event: dict[str, Any] = {
            "kind": "security",
            "event_type": event_type,
            "severity": severity,
            "timestamp": time.time(),
            "session_id": session_id,
            "seat_id": seat_id,
            "team": team,
            "role": role,
            "repo": repo,
            "summary": summary,
            "policy_hash": policy_hash,
            "custom_policy_hash": custom_policy_hash,
            "tool_result_tokens_saved": int(tool_result_tokens_saved),
            "schema_tokens_saved": int(schema_tokens_saved),
            "rolling_seat_spend_usd": float(rolling_seat_spend_usd),
            "details": dict(details) if details else {},
        }
        return self._enqueue("security", event)

    def emit_request_telemetry(
        self,
        *,
        session_id: str,
        seat_id: str = "default",
        team: str = "default",
        role: str = "",
        repo: str = "",
        model: str = "",
        backend: str = "",
        region: str = "",
        prompt_tokens: int = 0,
        cached_tokens: int = 0,
        completion_tokens: int = 0,
        raw_cost_usd: float = 0.0,
        actual_cost_usd: float = 0.0,
        saved_usd: float = 0.0,
        tool_result_tokens_saved: int = 0,
        schema_tokens_saved: int = 0,
        rolling_seat_spend_usd: float = 0.0,
        policy_hash: str = "",
        custom_policy_hash: str = "",
        compat_fixes: list[str] | None = None,
        breaker_action: str = "allow",
    ) -> bool:
        """Non-blocking, fail-open request telemetry emission (scrubbed before enqueue)."""
        if not self.enabled:
            return False
        event: dict[str, Any] = {
            "kind": "request",
            "event_type": "cachesurgeon.request",
            "severity": "medium" if breaker_action in ("warn", "pivot") else ("high" if breaker_action in ("trip", "block") else "info"),
            "timestamp": time.time(),
            "session_id": session_id,
            "seat_id": seat_id,
            "team": team,
            "role": role,
            "repo": repo,
            "model": model,
            "backend": backend,
            "region": region,
            "prompt_tokens": int(prompt_tokens),
            "cached_tokens": int(cached_tokens),
            "completion_tokens": int(completion_tokens),
            "raw_cost_usd": float(raw_cost_usd),
            "actual_cost_usd": float(actual_cost_usd),
            "saved_usd": float(saved_usd),
            "tool_result_tokens_saved": int(tool_result_tokens_saved),
            "schema_tokens_saved": int(schema_tokens_saved),
            "rolling_seat_spend_usd": float(rolling_seat_spend_usd),
            "policy_hash": policy_hash,
            "custom_policy_hash": custom_policy_hash,
            "compat_fixes": list(compat_fixes) if compat_fixes else [],
            "breaker_action": breaker_action,
        }
        return self._enqueue("request", event)

    def _drain_pending_into_queue(self) -> None:
        if self._queue is None:
            return
        with self._pending_lock:
            pending_items = list(self._pending)
            self._pending.clear()
        for item in pending_items:
            self._put_queue_nowait(item)

    async def start(self) -> None:
        """Starts the background export worker loop and flushes any pre-start pending events."""
        if not self.enabled or self._closed:
            return
        if self._worker_task is not None and not self._worker_task.done():
            self._drain_pending_into_queue()
            return
        self._loop = asyncio.get_running_loop()
        if self._queue is None:
            self._queue = asyncio.Queue(maxsize=self._max_queue_size)
        if self._client is None:
            self._client = httpx.AsyncClient(timeout=self._timeout_seconds)
            self._owns_client = True
        self._drain_pending_into_queue()
        self._worker_task = asyncio.create_task(self._worker_loop())

    async def _post_json(self, url: str, body_bytes: bytes, headers: dict[str, str]) -> bool:
        client = self._client
        if client is None:
            self._inc_failed()
            return False
        try:
            resp = await client.post(url, content=body_bytes, headers=headers)
            if 200 <= resp.status_code < 300:
                self._inc_exported()
                return True
            self._inc_failed()
            logger.warning("Telemetry export non-2xx status %s for %s", resp.status_code, url)
            return False
        except Exception as exc:
            self._inc_failed()
            logger.warning("Telemetry export error for %s: %s", url, exc)
            return False

    async def _dispatch_item(self, kind: str, event: dict[str, Any]) -> None:
        if self._otlp_endpoint:
            if kind == "security":
                url = _resolve_otlp_signal_url(self._otlp_endpoint, "logs")
                payload = build_otlp_log_payload(event, service_name=self._service_name)
            else:
                url = _resolve_otlp_signal_url(self._otlp_endpoint, "traces")
                payload = build_otlp_trace_payload(event, service_name=self._service_name)
            body_bytes = json.dumps(payload, separators=(",", ":"), default=str).encode("utf-8")
            headers = {"Content-Type": "application/json", **self._otlp_headers}
            await self._post_json(url, body_bytes, headers)

        if self._siem_webhook_url:
            payload = format_siem_payload(event, self._siem_format)
            body_bytes = json.dumps(payload, separators=(",", ":"), sort_keys=True, default=str).encode("utf-8")
            headers = {"Content-Type": "application/json"}
            if self._siem_webhook_secret:
                ts_str, sig_header = sign_siem_payload(body_bytes, self._siem_webhook_secret)
                headers["X-CacheSurgeon-Timestamp"] = ts_str
                headers["X-CacheSurgeon-Signature"] = sig_header
            await self._post_json(self._siem_webhook_url, body_bytes, headers)

    async def _worker_loop(self) -> None:
        queue = self._queue
        if queue is None:
            return
        while True:
            try:
                kind, event = await queue.get()
            except asyncio.CancelledError:
                break
            try:
                await self._dispatch_item(kind, event)
            except Exception as exc:  # pragma: no cover - defensive fail-open
                self._inc_failed()
                logger.debug("Telemetry dispatch failure (fail-open): %s", exc)
            finally:
                queue.task_done()

    async def flush(self, timeout: float = 2.0) -> None:
        """Waits up to ``timeout`` seconds for queued telemetry events to export."""
        if not self.enabled or self._closed:
            return
        if self._worker_task is None or self._worker_task.done():
            await self.start()
        # Allow any cross-thread call_soon_threadsafe enqueues to land in the queue.
        await asyncio.sleep(0)
        self._drain_pending_into_queue()
        if self._queue is None:
            return
        try:
            await asyncio.wait_for(self._queue.join(), timeout=max(0.0, float(timeout)))
        except (TimeoutError, asyncio.TimeoutError):
            logger.debug("Telemetry flush timed out after %.2fs", timeout)

    async def close(self) -> None:
        """Stops the worker loop and closes any internally owned HTTP client."""
        if self._closed:
            return
        self._closed = True
        task = self._worker_task
        self._worker_task = None
        if task is not None and not task.done():
            task.cancel()
            try:
                await task
            except (asyncio.CancelledError, Exception):
                pass
        if self._owns_client and self._client is not None:
            try:
                await self._client.aclose()
            except Exception as exc:
                logger.debug("Telemetry client close error: %s", exc)
        self._client = self._injected_client
        self._owns_client = False
