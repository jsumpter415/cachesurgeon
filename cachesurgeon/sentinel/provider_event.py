"""Content-free observations of terminal Anthropic Messages responses."""

from __future__ import annotations

import json
import logging
import re
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

import httpx

from cachesurgeon.sentinel.verifier import SentinelVerifier

_ERROR_TYPES = {
    "invalid_request", "invalid_request_error", "authentication_error", "billing_error",
    "permission_error", "not_found_error", "request_too_large", "rate_limit_error",
    "api_error", "overloaded_error",
}


@dataclass
class AnthropicEventObserver:
    verifier: SentinelVerifier
    session_id: str
    original_body: bytes
    streamed: bool
    saw_content_delta: bool = False
    message_id: str | None = None
    recorded: bool = False

    def observe(self, response: httpx.Response, data: Any) -> None:
        if self.recorded:
            return
        data = data if isinstance(data, dict) else {}
        event = data.get("type")
        error = data.get("error")
        error_type = error.get("type") if isinstance(error, dict) else None
        if response.status_code >= 400:
            outcome = "http_error"
        elif self.streamed and event == "message_start":
            message = data.get("message")
            if isinstance(message, dict):
                self.message_id = _identifier(message.get("id"), "msg_")
            return
        elif self.streamed and event == "content_block_delta":
            self.saw_content_delta = True
            return
        elif self.streamed and event == "error":
            outcome = "stream_error"
        else:
            if self.streamed and event != "message_delta":
                return
            terminal = data.get("delta") if self.streamed else data
            if not isinstance(terminal, dict) or terminal.get("stop_reason") != "refusal":
                return
            outcome = "refusal"

        try:
            wire = json.loads(response.request.content)
        except (ValueError, TypeError, AttributeError):
            wire = None
        try:
            original = json.loads(self.original_body)
        except (ValueError, TypeError, AttributeError):
            original = None
        model = wire.get("model") if isinstance(wire, dict) else None
        claims = {
            "target_kind": "anthropic_provider_event",
            "observed_at": datetime.now(timezone.utc).isoformat(),
            "outcome": outcome,
            "http_status": response.status_code,
            "stream_requested": self.streamed,
            "prior_content_delta_observed": self.saw_content_delta if self.streamed else None,
            "provider_request_id": _identifier(response.headers.get("request-id"), "req_")
                                   or _identifier(data.get("request_id"), "req_"),
            "provider_message_id": self.message_id or _identifier(data.get("id"), "msg_"),
            "error_type": error_type if isinstance(error_type, str) and error_type in _ERROR_TYPES else None,
            "requested_model": model if isinstance(model, str) and re.fullmatch(
                r"claude-(?:(?:opus|sonnet|haiku|fable)(?:-\d+){1,4}|(?:\d+-){1,2}(?:opus|sonnet|haiku)(?:-\d+){0,2})(?:-latest)?",
                model,
            ) else None,
            "request_json_changed": (wire != original) if (wire is not None and original is not None) else None,
        }
        self.recorded = True
        try:
            self.verifier.record_provider_event(self.session_id, claims)
        except (OSError, sqlite3.Error):
            logging.getLogger(__name__).warning("Could not persist the upstream event receipt.")

    def observe_http_error(self, response: httpx.Response) -> None:
        try:
            data = response.json()
        except (ValueError, UnicodeError):
            data = {}
        self.observe(response, data)


def _identifier(value: Any, prefix: str) -> str | None:
    if isinstance(value, str) and re.fullmatch(prefix + r"[A-Za-z0-9_-]{1,96}", value):
        return value
    return None
