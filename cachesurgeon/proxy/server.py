"""FastAPI multi-protocol proxy server, live SSE Cockpit feed, and Demo Simulator."""

from __future__ import annotations

import asyncio
import fnmatch
import hashlib
import hmac
import json
import logging
import os
import secrets
import time
from collections import OrderedDict
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, AsyncIterator
from uuid import uuid4

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ValidationError

from cachesurgeon import __version__
from cachesurgeon.config import CacheSurgeonSettings, GuardrailPolicy, estimate_costs, resolve_model_key
from cachesurgeon.engine import (
    ApprovalQueue,
    CascadeRouter,
    CircuitBreaker,
    CompatNormalizationReport,
    CompatibilityNormalizer,
    PassiveTTLAnalyzer,
    PolicyPack,
    PrefixSurgeon,
    SecretVault,
    StreamRehydrator,
    TTLCacheWarmer,
    ToolCallFirewall,
    extract_cache_isolation_hash,
    extract_mcp_tool_annotations,
    load_policy_pack,
    same_family_fallback,
)
from cachesurgeon.engine.policy_pack import load_policy_pack_profile
from cachesurgeon.engine.tool_firewall import StreamToolCallGuard
from cachesurgeon.engine.tool_result_surgeon import ToolResultSurgeon
from cachesurgeon.proxy.auth import (
    IdentityResolver,
    JWTVerificationError,
    VerifiedPrincipal,
    is_admin_role,
    is_finops_role,
)
from cachesurgeon.proxy.backends import (
    BedrockEventStreamDecoder,
    StickyRegionRouter,
    build_bedrock_request,
    build_gemini_request,
    build_vertex_request,
    detect_cloud_backend,
    extract_gemini_usage,
    gemini_response_to_openai_chat,
)
from cachesurgeon.licensing import DEFAULT_PUBLIC_KEY_B64, LicenseStatus, verify_license_key
from cachesurgeon.licensing.billing import (
    SubscriptionMetadataError,
    can_deliver_to_buyer,
    fulfillment_cipher,
    is_live_stripe_order,
    provision_from_webhook,
    send_license_email,
    verify_hmac_signature,
)
from cachesurgeon.receipts import render_executive_receipt_html
from cachesurgeon.sentinel import (
    BlackBoxAutopilot,
    FlightRecorder,
    PolicyTimeMachine,
    SchemaTaxAdvisor,
    SecretProvenanceGuard,
    SentinelVerifier,
    ToolRugPullGuard,
    build_governance_attestation,
    export_autopsy_capsule,
    is_upstream_safeguard_refusal,
)
from cachesurgeon.sentinel.governance import (
    compute_policy_hash,
    is_http200_json_refusal,
    is_sse_safeguard_event,
    is_upstream_overload,
)
from cachesurgeon.sentinel.provider_event import AnthropicEventObserver
from cachesurgeon.sentinel.simulator import run_sentinel_simulation
from cachesurgeon.storage import TelemetryLedger
from cachesurgeon.storage.ledger import finops_chargeback_csv
from cachesurgeon.telemetry import EnterpriseTelemetryExporter

WEB_DIR = Path(__file__).resolve().parent.parent / "web"


class LicenseApplyRequest(BaseModel):
    license_key: str
    public_key_b64: str | None = None


@dataclass(frozen=True)
class UsageMetrics:
    prompt_tokens: int = 0
    cached_tokens: int = 0
    completion_tokens: int = 0
    input_tokens: int = 0
    cache_creation_tokens: int = 0
    cache_creation_5m_tokens: int = 0
    cache_creation_1h_tokens: int = 0
    cache_creation_unknown_tokens: int = 0
    usage_observed: bool = False


def _anthropic_usage_metrics(usage: dict[str, Any]) -> UsageMetrics:
    """Extracts Anthropic usage including nested cache_creation 5m/1h tiers without double counting.

    Requires at least one input-side usage field so incomplete streams (e.g. output_tokens only)
    are not treated as settled input_tokens=0. Unattributed cache_creation tokens without an
    explicit 5m/1h breakdown are recorded in cache_creation_unknown_tokens rather than assumed 5m.
    """
    input_side_observed = any(
        usage.get(k) is not None
        for k in ("input_tokens", "cache_read_input_tokens", "cache_creation_input_tokens")
    )
    out_tok = max(0, int(usage.get("output_tokens") or 0))
    if not input_side_observed:
        return UsageMetrics(completion_tokens=out_tok, usage_observed=False)

    base_in = max(0, int(usage.get("input_tokens") or 0))
    cache_read = max(0, int(usage.get("cache_read_input_tokens") or 0))
    cache_create_top = max(0, int(usage.get("cache_creation_input_tokens") or 0))
    nested = usage.get("cache_creation")
    c5m = 0
    c1h = 0
    if isinstance(nested, dict):
        if nested.get("ephemeral_5m_input_tokens") is not None:
            c5m = max(0, int(nested.get("ephemeral_5m_input_tokens") or 0))
        if nested.get("ephemeral_1h_input_tokens") is not None:
            c1h = max(0, int(nested.get("ephemeral_1h_input_tokens") or 0))

    cache_create = max(cache_create_top, c5m + c1h)
    c_unk = max(0, cache_create - (c5m + c1h))

    return UsageMetrics(
        prompt_tokens=base_in + cache_read + cache_create,
        cached_tokens=cache_read,
        completion_tokens=out_tok,
        input_tokens=base_in,
        cache_creation_tokens=cache_create,
        cache_creation_5m_tokens=c5m,
        cache_creation_1h_tokens=c1h,
        cache_creation_unknown_tokens=c_unk,
        usage_observed=True,
    )


class _AnthropicStreamUsageAccumulator:
    """Merges Anthropic SSE message_start.message.usage and cumulative message_delta.usage without double counting."""

    def __init__(self) -> None:
        self._merged: dict[str, Any] = {}
        self._nested_cc: dict[str, int] = {}
        self._seen = False

    def _merge_usage(self, usage: dict[str, Any]) -> None:
        for key in (
            "input_tokens",
            "cache_read_input_tokens",
            "cache_creation_input_tokens",
            "output_tokens",
        ):
            val = usage.get(key)
            if val is not None:
                self._seen = True
                prev = int(self._merged.get(key) or 0)
                self._merged[key] = max(prev, max(0, int(val)))
        nested = usage.get("cache_creation")
        if isinstance(nested, dict):
            for sub in ("ephemeral_5m_input_tokens", "ephemeral_1h_input_tokens"):
                sub_val = nested.get(sub)
                if sub_val is not None:
                    self._seen = True
                    prev = int(self._nested_cc.get(sub) or 0)
                    self._nested_cc[sub] = max(prev, max(0, int(sub_val)))
            if self._nested_cc:
                self._merged["cache_creation"] = dict(self._nested_cc)

    def feed(self, event: dict[str, Any]) -> None:
        event_type = event.get("type")
        if event_type == "message_start":
            msg = event.get("message")
            if isinstance(msg, dict) and isinstance(msg.get("usage"), dict):
                self._merge_usage(msg["usage"])
        elif event_type == "message_delta":
            if isinstance(event.get("usage"), dict):
                self._merge_usage(event["usage"])
        elif isinstance(event.get("usage"), dict):
            self._merge_usage(event["usage"])

    def to_metrics(self) -> UsageMetrics:
        if not self._seen:
            return UsageMetrics(usage_observed=False)
        return _anthropic_usage_metrics(self._merged)


def _responses_usage_metrics(usage: dict[str, Any]) -> UsageMetrics:
    """Extracts OpenAI Responses API usage (`input_tokens`, `output_tokens`, `cached_tokens`)."""
    observed = usage.get("input_tokens") is not None
    out_tok = max(0, int(usage.get("output_tokens") or 0))
    if not observed:
        return UsageMetrics(completion_tokens=out_tok, usage_observed=False)
    in_tok = max(0, int(usage.get("input_tokens") or 0))
    details = usage.get("input_tokens_details") or {}
    cached_tok = max(0, int(details.get("cached_tokens") or 0)) if isinstance(details, dict) else 0
    return UsageMetrics(
        prompt_tokens=in_tok,
        cached_tokens=cached_tok,
        completion_tokens=out_tok,
        input_tokens=max(0, in_tok - cached_tok),
        usage_observed=True,
    )


def _extract_usage_metrics(
    data: dict[str, Any], provider: str, api_style: str | None = None
) -> UsageMetrics:
    """Returns structured UsageMetrics across OpenAI Chat, OpenAI Responses, Anthropic, Gemini, and Ollama."""
    if isinstance(data, dict) and isinstance(data.get("usageMetadata"), dict):
        p_tok, c_tok, out_tok = extract_gemini_usage(data)
        return UsageMetrics(
            prompt_tokens=p_tok,
            cached_tokens=c_tok,
            completion_tokens=out_tok,
            input_tokens=max(0, p_tok - c_tok),
            usage_observed=True,
        )
    usage = data.get("usage")
    if not isinstance(usage, dict):
        return UsageMetrics(usage_observed=False)
    if provider == "anthropic":
        return _anthropic_usage_metrics(usage)
    if api_style == "responses" or (
        usage.get("input_tokens") is not None and usage.get("prompt_tokens") is None
    ):
        return _responses_usage_metrics(usage)

    observed = usage.get("prompt_tokens") is not None
    comp_tok = max(0, int(usage.get("completion_tokens") or 0))
    if not observed:
        return UsageMetrics(completion_tokens=comp_tok, usage_observed=False)
    prompt_tok = max(0, int(usage.get("prompt_tokens") or 0))
    details = usage.get("prompt_tokens_details") or {}
    details_cached = max(0, int(details.get("cached_tokens") or 0)) if isinstance(details, dict) else 0
    # DeepSeek and some OpenAI-compatible APIs emit both fields; take max to prevent double-counting.
    top_hit = max(0, int(usage.get("prompt_cache_hit_tokens") or 0))
    cached_tok = min(prompt_tok, max(details_cached, top_hit))
    return UsageMetrics(
        prompt_tokens=prompt_tok,
        cached_tokens=cached_tok,
        completion_tokens=comp_tok,
        input_tokens=max(0, prompt_tok - cached_tok),
        usage_observed=True,
    )


def _detect_silent_model_mismatch(requested_model: str, served_model: str) -> tuple[bool, str, str]:
    """Detects silent upstream model substitution when both models resolve to distinct canonical keys."""
    req_key = resolve_model_key(requested_model or "")
    served_key = resolve_model_key(served_model or "")
    if req_key is not None and served_key is not None and req_key != served_key:
        return True, req_key, served_key
    return False, (req_key or ""), (served_key or "")


def _extract_usage(data: dict[str, Any], provider: str) -> tuple[int, int, int]:
    """Returns (prompt_tokens, cached_tokens, completion_tokens) across OpenAI/Anthropic/Ollama."""
    m = _extract_usage_metrics(data, provider)
    return m.prompt_tokens, m.cached_tokens, m.completion_tokens


def _extract_response_tool_names(
    resp_json: dict[str, Any], provider: str, api_style: str | None = None
) -> list[str]:
    """Extracts model-emitted tool names from a non-streaming response for SchemaTax tracking."""
    names: list[str] = []
    if not isinstance(resp_json, dict):
        return names
    if provider == "anthropic":
        content = resp_json.get("content")
        if isinstance(content, list):
            for block in content:
                if isinstance(block, dict) and block.get("type") == "tool_use":
                    n = str(block.get("name") or "").strip()
                    if n:
                        names.append(n)
        return names
    if api_style == "responses" or ("output" in resp_json and "choices" not in resp_json):
        output_items = resp_json.get("output")
        if isinstance(output_items, list):
            for item in output_items:
                if isinstance(item, dict) and item.get("type") in ("function_call", "custom_tool_call"):
                    n = str(item.get("name") or "").strip()
                    if n:
                        names.append(n)
        return names
    choices = resp_json.get("choices")
    if isinstance(choices, list):
        for choice in choices:
            msg = choice.get("message") if isinstance(choice, dict) else None
            if not isinstance(msg, dict):
                continue
            tool_calls = msg.get("tool_calls")
            if isinstance(tool_calls, list):
                for tc in tool_calls:
                    fn = tc.get("function") if isinstance(tc, dict) else None
                    if isinstance(fn, dict):
                        n = str(fn.get("name") or "").strip()
                        if n:
                            names.append(n)
    return names


def _passthrough_response_headers(upstream_headers: httpx.Headers) -> dict[str, str]:
    """Selects retry, rate-limit, and request-ID response headers without hop-by-hop or X-CacheSurgeon-* overrides."""
    exact_keys = {
        "retry-after",
        "x-should-retry",
        "request-id",
        "x-request-id",
        "openai-processing-ms",
        "openai-version",
    }
    prefixes = ("anthropic-ratelimit-", "x-ratelimit-")
    hop_by_hop = {"content-length", "transfer-encoding", "content-encoding", "connection"}
    out: dict[str, str] = {}
    for k, v in upstream_headers.items():
        lk = k.lower()
        if lk in hop_by_hop or lk.startswith("x-cachesurgeon-"):
            continue
        if lk in exact_keys or lk.startswith(prefixes):
            out[k] = v
    return out


def _estimate_request_cache_write_tokens(
    payload: dict[str, Any], provider: str, api_style: str
) -> int:
    """Estimates static cacheable prefix tokens (tools + system/instructions) for velocity gating."""
    prefix_parts: dict[str, Any] = {}
    tools = payload.get("tools")
    if isinstance(tools, list) and tools:
        prefix_parts["tools"] = tools
    if provider == "anthropic":
        sys_val = payload.get("system")
        if sys_val:
            prefix_parts["system"] = sys_val
    elif api_style == "responses":
        if payload.get("instructions"):
            prefix_parts["instructions"] = payload["instructions"]
        inp = payload.get("input")
        if isinstance(inp, list):
            sys_msgs = [
                m for m in inp if isinstance(m, dict) and m.get("role") in ("system", "developer")
            ]
            if sys_msgs:
                prefix_parts["system_messages"] = sys_msgs
    else:
        msgs = payload.get("messages")
        if isinstance(msgs, list):
            sys_msgs = [
                m for m in msgs if isinstance(m, dict) and m.get("role") in ("system", "developer")
            ]
            if sys_msgs:
                prefix_parts["system_messages"] = sys_msgs

    if not prefix_parts:
        return 0
    raw_len = len(json.dumps(prefix_parts, ensure_ascii=False))
    return raw_len // 4 if raw_len >= 64 else 0


def _is_visible_stream_content_event(
    parsed: dict[str, Any], provider: str, api_style: str
) -> bool:
    """Returns True when an SSE event delivers visible text, thinking, or a tool call start."""
    ev_type = parsed.get("type")
    if provider == "anthropic" or api_style == "messages":
        if ev_type == "content_block_delta":
            delta = parsed.get("delta")
            if isinstance(delta, dict):
                dtype = delta.get("type")
                if dtype == "text_delta" and bool(delta.get("text")):
                    return True
                if dtype == "thinking_delta" and bool(delta.get("thinking")):
                    return True
        elif ev_type == "content_block_start":
            cb = parsed.get("content_block")
            if isinstance(cb, dict) and cb.get("type") == "tool_use":
                return True
        return False
    if api_style == "responses":
        if ev_type == "response.output_text.delta" and bool(parsed.get("delta")):
            return True
        if ev_type == "response.output_item.added":
            item = parsed.get("item")
            if isinstance(item, dict) and item.get("type") in ("function_call", "custom_tool_call"):
                return True
        return False
    choices = parsed.get("choices")
    if isinstance(choices, list) and choices and isinstance(choices[0], dict):
        delta = choices[0].get("delta")
        if isinstance(delta, dict):
            content = delta.get("content")
            if isinstance(content, str) and content:
                return True
            if isinstance(content, list) and content:
                return True
            if delta.get("tool_calls"):
                return True
    return False


_PRE_DELTA_HOLD_EVENTS = frozenset(
    {
        "error",
        "message_delta",
        "response.failed",
        "response.incomplete",
        "response.refusal.delta",
    }
)


logger = logging.getLogger(__name__)


class CacheSurgeonRuntime:
    """Coordinates all active engines, SQLite telemetry, licensing, and SSE subscribers."""

    def __init__(self, settings: CacheSurgeonSettings) -> None:
        self.settings = settings
        self.policy = settings.policy.model_copy(deep=True)
        self.policy_pack: PolicyPack | None = None
        if settings.policy_file is not None:
            self.policy_pack = load_policy_pack(
                settings.policy_file,
                profile=settings.policy_profile or None,
            )
            if self.policy_pack.policy_overrides:
                merged = self.policy.model_dump()
                merged.update(self.policy_pack.policy_overrides)
                self.policy = GuardrailPolicy(**merged)
            self.policy.read_only_mode = bool(
                self.policy.read_only_mode or self.policy_pack.read_only_mode
            )
            self.policy.custom_policy_hash = self.policy_pack.canonical_hash
        self.surgeon = PrefixSurgeon()
        self.tool_result_surgeon = ToolResultSurgeon()
        self.vault = SecretVault()
        self.breaker = CircuitBreaker()
        self._cw_elevated_sessions: set[str] = set()
        self.router = CascadeRouter()
        self.region_router = StickyRegionRouter()
        self.compat_normalizer = CompatibilityNormalizer()
        self.firewall = ToolCallFirewall()
        self.ttl_warmer = TTLCacheWarmer()
        self.ttl_analyzer = PassiveTTLAnalyzer()
        self.approval_queue = ApprovalQueue(on_change=self._on_approval_change)
        merged_team_policies: dict[str, dict[str, Any]] = {
            k: dict(v) for k, v in (settings.team_policies or {}).items() if isinstance(v, dict)
        }
        if self.policy_pack is not None and self.policy_pack.team_policies:
            for tk, tv in self.policy_pack.team_policies.items():
                base_entry = dict(merged_team_policies.get(tk, {}))
                base_entry.update(tv)
                merged_team_policies[tk] = base_entry
        role_policies = (
            {k: dict(v) for k, v in self.policy_pack.role_policies.items()}
            if self.policy_pack is not None and self.policy_pack.role_policies
            else {}
        )
        self.identity_resolver = IdentityResolver(
            oidc_issuer=settings.oidc_issuer,
            oidc_audience=settings.oidc_audience,
            oidc_jwks_url=settings.oidc_jwks_url,
            oidc_jwks_json=settings.oidc_jwks_json,
            oidc_hs256_secret=settings.oidc_hs256_secret,
            oidc_required=settings.oidc_required,
            oidc_seat_claim=settings.oidc_seat_claim,
            oidc_team_claim=settings.oidc_team_claim,
            oidc_role_claim=settings.oidc_role_claim,
            proxy_api_key_identities=settings.proxy_api_key_identities,
            team_policies=merged_team_policies,
            role_policies=role_policies,
        )
        self.telemetry = EnterpriseTelemetryExporter(
            otlp_endpoint=settings.otlp_endpoint,
            otlp_headers=settings.otlp_headers,
            siem_webhook_url=settings.siem_webhook_url,
            siem_webhook_secret=settings.siem_webhook_secret,
            siem_format=settings.siem_format,
        )
        self._scope_hmac_key = secrets.token_bytes(32)
        self._clock = time.time
        self.ledger = TelemetryLedger(settings.db_path)
        if (
            settings.policy == GuardrailPolicy()
            and self.policy_pack is None
            and hasattr(self.ledger, "get_active_policy")
        ):
            saved = self.ledger.get_active_policy()
            if isinstance(saved, dict) and saved:
                merged = self.policy.model_dump()
                for k, v in saved.items():
                    if k in merged:
                        merged[k] = v
                try:
                    self.policy = GuardrailPolicy(**merged)
                except (ValidationError, ValueError) as exc:
                    logger.warning(
                        "Ignoring invalid persisted runtime_policy in SQLite; using defaults: %s",
                        exc,
                    )
        self.rug_pull_guard = ToolRugPullGuard(ledger=self.ledger)
        self.provenance_guard = SecretProvenanceGuard(self.vault)
        self.schema_tax = SchemaTaxAdvisor(ledger=self.ledger)
        self.sentinel_verifier = SentinelVerifier(data_dir=self.settings.data_dir, ledger=self.ledger)
        # Authenticated budgets read their own ledger balance at admission, including live assignments.
        if not settings.proxy_api_keys:
            self.breaker.hydrate_spend(self.ledger.session_spend_totals())
            self.breaker.hydrate_tokens(self.ledger.session_token_totals())
        self._hydrate_cache_writes()
        self.public_key_b64 = (
            os.environ.get("CACHESURGEON_PUBLIC_KEY_B64", "").strip() or DEFAULT_PUBLIC_KEY_B64
        )
        self._license: LicenseStatus = verify_license_key(settings.license_key, self.public_key_b64)
        self._client: httpx.AsyncClient | None = None
        self._stream_telemetry_tasks: set[asyncio.Task[None]] = set()
        self._subscribers: set[asyncio.Queue[dict[str, Any]]] = set()
        self._last_session_model: OrderedDict[str, str] = OrderedDict()
        self._refusal_strikes: OrderedDict[tuple[str, str], dict[str, Any]] = OrderedDict()

    def _check_model_switch_warning(self, session_id: str, requested_model: str) -> bool:
        """Records the session's requested model and returns True on a mid-session model switch."""
        if not requested_model:
            return False
        prev = self._last_session_model.get(session_id)
        self._last_session_model[session_id] = requested_model
        self._last_session_model.move_to_end(session_id)
        while len(self._last_session_model) > 2048:
            self._last_session_model.popitem(last=False)
        if not prev:
            return False
        prev_key = resolve_model_key(prev)
        curr_key = resolve_model_key(requested_model)
        if prev_key is not None and curr_key is not None:
            return prev_key != curr_key
        return prev.strip().lower() != requested_model.strip().lower()

    def _record_refusal_strike(
        self,
        session_id: str,
        original_model: str,
        fb_model: str,
        fb_provider: str,
        ttl_seconds: int,
    ) -> None:
        if not session_id or session_id.startswith("anonymous-") or not original_model:
            return
        key = (session_id, original_model.strip().lower())
        now = time.monotonic()
        entry = self._refusal_strikes.get(key)
        if entry is None or now >= float(entry.get("expires_at", 0.0)):
            entry = {
                "count": 1,
                "fallback_model": fb_model,
                "fallback_provider": fb_provider,
                "expires_at": now + max(60, int(ttl_seconds)),
            }
        else:
            entry["count"] = int(entry.get("count", 0)) + 1
            entry["fallback_model"] = fb_model
            entry["fallback_provider"] = fb_provider
            entry["expires_at"] = now + max(60, int(ttl_seconds))
        self._refusal_strikes[key] = entry
        self._refusal_strikes.move_to_end(key)
        while len(self._refusal_strikes) > 2048:
            self._refusal_strikes.popitem(last=False)

    def _get_sticky_refusal_route(
        self,
        session_id: str,
        original_model: str,
        threshold: int,
    ) -> tuple[str, str] | None:
        if threshold <= 0 or not session_id or session_id.startswith("anonymous-") or not original_model:
            return None
        key = (session_id, original_model.strip().lower())
        entry = self._refusal_strikes.get(key)
        if entry is None:
            return None
        if time.monotonic() >= float(entry.get("expires_at", 0.0)):
            self._refusal_strikes.pop(key, None)
            return None
        if int(entry.get("count", 0)) >= threshold:
            self._refusal_strikes.move_to_end(key)
            return str(entry.get("fallback_model") or ""), str(entry.get("fallback_provider") or "")
        return None

    def _record_silent_model_downgrade(
        self,
        *,
        session_id: str,
        seat_id: str,
        repo: str,
        team: str,
        role: str,
        requested_model: str,
        served_model: str,
        req_key: str,
        served_key: str,
        streaming: bool,
    ) -> None:
        summary = (
            f"Silent upstream model substitution detected: requested '{requested_model}' ({req_key}) "
            f"but upstream served '{served_model}' ({served_key})."
        )
        self.ledger.record_incident(
            session_id=session_id,
            kind="silent_model_downgrade",
            severity="medium",
            summary=summary,
            meta={
                "requested_model": requested_model,
                "served_model": served_model,
                "requested_key": req_key,
                "served_key": served_key,
                "streaming": streaming,
            },
            seat_id=seat_id,
            repo=repo,
            team=team,
        )
        self.ledger.record_sentinel_finding(
            {
                "session_id": session_id,
                "seat_id": seat_id,
                "repo": repo,
                "kind": "silent_model_downgrade",
                "severity": "medium",
                "tool_name": "",
                "summary": summary,
                "evidence": {
                    "requested_model": requested_model,
                    "served_model": served_model,
                    "requested_key": req_key,
                    "served_key": served_key,
                    "streaming": streaming,
                },
                "is_demo": False,
            }
        )
        self._emit_security_event(
            "silent_model_downgrade",
            severity="medium",
            session_id=session_id,
            seat_id=seat_id,
            team=team,
            role=role,
            repo=repo,
            summary=summary,
            details={
                "requested_model": requested_model,
                "served_model": served_model,
                "requested_key": req_key,
                "served_key": served_key,
                "streaming": streaming,
            },
        )

    def _hydrate_cache_writes(self) -> None:
        self.breaker.hydrate_cache_writes(
            self.ledger.recent_cache_write_events(self.policy.cache_write_window_seconds),
            window_seconds=self.policy.cache_write_window_seconds,
        )

    async def startup(self) -> None:
        self._hydrate_cache_writes()
        self._client = httpx.AsyncClient(
            limits=httpx.Limits(max_keepalive_connections=20, max_connections=60),
            timeout=httpx.Timeout(connect=10.0, read=None, write=60.0, pool=10.0),
        )
        await self.telemetry.start()

    async def shutdown(self) -> None:
        if self._stream_telemetry_tasks:
            await asyncio.gather(*self._stream_telemetry_tasks, return_exceptions=True)
        await self.telemetry.close()
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    def _effective_policy_for_principal(
        self, principal: VerifiedPrincipal | None
    ) -> GuardrailPolicy:
        if principal is None:
            return self.policy
        merged = self.policy.model_dump()
        changed = False
        if principal.policy_profile and self.settings.policy_file is not None:
            try:
                prof_pack = load_policy_pack_profile(
                    self.settings.policy_file, principal.policy_profile
                )
                if prof_pack.policy_overrides:
                    merged.update(prof_pack.policy_overrides)
                merged["read_only_mode"] = bool(
                    merged.get("read_only_mode", False) or prof_pack.read_only_mode
                )
                merged["custom_policy_hash"] = prof_pack.canonical_hash
                changed = True
            except (FileNotFoundError, OSError, ValueError) as exc:
                logger.warning(
                    "Ignoring principal policy_profile=%r: %s",
                    principal.policy_profile,
                    exc,
                )
        for field_name in ("max_session_usd", "max_seat_daily_usd", "max_team_daily_usd", "read_only_mode"):
            val = getattr(principal, field_name, None)
            if val is not None:
                merged[field_name] = val
                changed = True
        if not changed:
            return self.policy
        try:
            return GuardrailPolicy(**merged)
        except (ValidationError, ValueError) as exc:
            logger.warning("Ignoring invalid principal policy overlay: %s", exc)
            return self.policy

    def _emit_security_event(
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
        policy: GuardrailPolicy | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        if not self.telemetry.enabled:
            return
        pol = policy or self.policy
        try:
            self.telemetry.emit_security_event(
                event_type,
                severity=severity,
                session_id=session_id,
                seat_id=seat_id,
                team=team,
                role=role,
                repo=repo,
                summary=summary,
                policy_hash=compute_policy_hash(pol),
                custom_policy_hash=pol.custom_policy_hash,
                details=details,
            )
        except Exception:
            logger.debug("Fail-open telemetry security emit error", exc_info=True)

    def _emit_request_telemetry(
        self,
        *,
        session_id: str,
        seat_id: str,
        team: str,
        role: str,
        repo: str,
        model: str,
        backend: str,
        region: str,
        um: UsageMetrics,
        raw_usd: float,
        actual_usd: float,
        saved_usd: float,
        tool_result_tokens_saved: int,
        schema_tokens_saved: int,
        policy: GuardrailPolicy,
        compat_fixes: list[str],
        breaker_action: str,
    ) -> None:
        if not self.telemetry.enabled:
            return
        try:
            rolling_seat = self.ledger.rolling_seat_spend(seat_id, hours=24)
            self.telemetry.emit_request_telemetry(
                session_id=session_id,
                seat_id=seat_id,
                team=team,
                role=role,
                repo=repo,
                model=model,
                backend=backend,
                region=region,
                prompt_tokens=um.prompt_tokens,
                cached_tokens=um.cached_tokens,
                completion_tokens=um.completion_tokens,
                raw_cost_usd=raw_usd,
                actual_cost_usd=actual_usd,
                saved_usd=saved_usd,
                tool_result_tokens_saved=tool_result_tokens_saved,
                schema_tokens_saved=schema_tokens_saved,
                rolling_seat_spend_usd=rolling_seat,
                policy_hash=compute_policy_hash(policy),
                custom_policy_hash=policy.custom_policy_hash,
                compat_fixes=compat_fixes,
                breaker_action=breaker_action,
            )
        except Exception:
            logger.debug("Fail-open telemetry request emit error", exc_info=True)

    def _inbound_headers_sanitized(self, request: Request) -> dict[str, str]:
        omit_auth = bool(getattr(request.state, "proxy_key_via_bearer", False))
        out: dict[str, str] = {}
        for k, v in request.headers.items():
            if omit_auth and k.lower() == "authorization":
                continue
            out[k] = v
        return out

    def _stream_telemetry_done(self, task: asyncio.Task[None]) -> None:
        self._stream_telemetry_tasks.discard(task)
        if not task.cancelled() and (error := task.exception()) is not None:
            logger.error("Failed to persist Responses stream telemetry", exc_info=error)

    def _on_approval_change(self, event_type: str, record: dict[str, Any]) -> None:
        try:
            self.broadcast({"type": event_type, "approval": record, "snapshot": self.snapshot()})
        except Exception:
            logger.debug("Failed to broadcast approval event %s", event_type, exc_info=True)

    def broadcast(self, event: dict[str, Any]) -> None:
        dead: list[asyncio.Queue[dict[str, Any]]] = []
        for q in self._subscribers:
            try:
                q.put_nowait(event)
            except asyncio.QueueFull:
                dead.append(q)
        for q in dead:
            self._subscribers.discard(q)

    def sentinel_status(self) -> dict[str, Any]:
        pins = self.ledger.list_tool_pins()
        findings = self.ledger.list_sentinel_findings(limit=50)
        verifications = self.ledger.list_sentinel_verifications(limit=1)
        return {
            "pinned_count": sum(1 for p in pins if p.get("status") in ("pinned", "approved")),
            "quarantined_count": sum(1 for p in pins if p.get("status") == "quarantined"),
            "auto_repinned_count": sum(1 for f in findings if f.get("kind") == "rug_pull_auto_repinned"),
            "provenance_blocks": sum(1 for f in findings if f.get("kind") == "provenance_exfil_blocked"),
            "latest_verification": verifications[0] if verifications else None,
            "findings": findings[:20],
            "node_public_key": self.sentinel_verifier.public_key_b64,
        }

    @property
    def license(self) -> LicenseStatus:
        return self._license.current()

    def snapshot(self) -> dict[str, Any]:
        status = self.license
        return {
            "version": __version__,
            "org_name": self.settings.org_name,
            "license": {
                "valid": status.valid,
                "tier": status.tier,
                "org": status.org,
                "seats": status.seats,
                "expires_at": status.expires_at,
                "features": status.features,
                "error": status.error,
            },
            "policy": self.policy.model_dump(),
            "policy_pack": (
                {
                    "source_path": self.policy_pack.source_path,
                    "profile": self.policy_pack.profile,
                    "canonical_hash": self.policy_pack.canonical_hash,
                    "custom_rules_count": len(self.policy_pack.custom_rules),
                    "read_only_mode": self.policy_pack.read_only_mode,
                }
                if self.policy_pack is not None
                else None
            ),
            "approvals": self.approval_queue.list_approvals(),
            "summary": self.ledger.summary(),
            "ttl_warmer": self.ttl_warmer.stats(),
            "ttl_analysis": self.ttl_analyzer.report(now_ts=self._clock()),
            "requests": self.ledger.recent_requests(30),
            "incidents": self.ledger.recent_incidents(25),
            "sentinel": self.sentinel_status(),
        }

    def apply_license(self, key: str, public_key_b64: str | None = None) -> LicenseStatus:
        pub = (public_key_b64 or self.public_key_b64).strip()
        if pub:
            self.public_key_b64 = pub
        self._license = verify_license_key(key, self.public_key_b64)
        self.broadcast({"type": "license_updated", "snapshot": self.snapshot()})
        return self.license

    def _resolve_upstream(
        self,
        target_provider: str,
        incoming_provider: str,
        query: str = "",
        api_style: str = "chat_completions",
    ) -> str:
        if target_provider == "ollama":
            suffix = "/responses" if api_style == "responses" else "/chat/completions"
            return f"{self.settings.ollama_upstream}{suffix}"
        if incoming_provider == "anthropic" or api_style == "messages":
            base = f"{self.settings.anthropic_upstream}/v1/messages"
        elif api_style == "responses":
            base = f"{self.settings.openai_upstream}/responses"
        else:
            base = f"{self.settings.openai_upstream}/chat/completions"
        if query:
            sep = "&" if "?" in base else "?"
            return f"{base}{sep}{query}"
        return base

    def _forward_headers(self, request: Request, target_provider: str) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if target_provider == "ollama":
            # Strictly withhold all cloud credentials and provider-specific headers from local Ollama
            return headers

        omit_auth = bool(getattr(request.state, "proxy_key_via_bearer", False))
        for k, v in request.headers.items():
            lk = k.lower()
            if lk == "authorization":
                if not omit_auth:
                    headers[k] = v
            elif lk == "x-api-key":
                headers[k] = v
            elif target_provider == "anthropic" and lk.startswith("anthropic-"):
                headers[k] = v
            elif target_provider == "openai" and lk.startswith("openai-"):
                headers[k] = v
        return headers

    @staticmethod
    def _is_stateful_responses_payload(payload: dict[str, Any]) -> bool:
        return bool(payload.get("previous_response_id")) or bool(payload.get("conversation"))

    def _apply_local_speed_mode(self, payload: dict[str, Any], api_style: str) -> None:
        if self.policy.local_speed_mode not in ("turbo", "balanced"):
            return
        effort = "none" if self.policy.local_speed_mode == "turbo" else "low"
        if api_style == "responses":
            reasoning = dict(payload.get("reasoning") or {})
            reasoning["effort"] = effort
            payload["reasoning"] = reasoning
        else:
            payload["reasoning_effort"] = effort

    def _request_session(self, request: Request, payload: dict[str, Any]) -> tuple[str, bool]:
        label = (
            request.headers.get("x-cachesurgeon-session")
            or request.headers.get("x-session-id")
            or request.headers.get("x-claude-code-session-id")
            or request.headers.get("session_id")
            or (payload.get("user") if isinstance(payload.get("user"), str) else "")
        ).strip()
        principal = getattr(request.state, "proxy_principal", "")
        if label and label.lower() != "default":
            if len(label) > 256 or label.startswith("anonymous-"):
                raise HTTPException(status_code=400, detail="Choose a shorter, non-reserved session ID.")
            return (f"{principal}:{label}" if principal else label), True
        return f"anonymous-{principal}-{uuid4().hex}", False

    def _auth_scope_fingerprint(self, request: Request) -> str:
        """One-way ephemeral HMAC over auth/beta headers for prefix isolation (retains zero raw keys)."""
        material = "|".join(
            [
                request.headers.get("x-api-key", ""),
                request.headers.get("authorization", ""),
                request.headers.get("anthropic-beta", ""),
                request.headers.get("anthropic-version", ""),
            ]
        ).encode("utf-8")
        return hmac.new(self._scope_hmac_key, material, hashlib.sha256).hexdigest()[:16]

    def _record_cache_write_velocity_incident(
        self,
        *,
        budget_session: str,
        session_id: str,
        verdict: Any,
        seat_id: str,
        repo: str,
    ) -> None:
        tier = verdict.cache_write_tier
        if tier == "normal":
            self._cw_elevated_sessions.discard(budget_session)
            return
        meta = {
            "tier": tier,
            "pct": verdict.cache_write_pct,
            "window_tokens": verdict.cache_write_tokens_window,
            "inflight_estimate": verdict.cache_write_inflight_estimate,
        }
        if tier == "elevated":
            if budget_session in self._cw_elevated_sessions:
                return
            self._cw_elevated_sessions.add(budget_session)
            severity = "info"
            desc = "Elevated cache-write velocity"
        elif tier == "warning":
            severity = "medium"
            desc = "Cache-write velocity warning"
        else:
            severity = "high"
            desc = "Cache-write velocity exceeded in warn mode"
        self.ledger.record_incident(
            session_id=session_id,
            kind="cache_write_velocity",
            severity=severity,
            summary=(
                f"{desc} ({verdict.cache_write_pct:.1f}% of "
                f"{self.policy.max_cache_write_tokens_per_window:,} token / "
                f"{self.policy.cache_write_window_seconds}s window)."
            ),
            meta=meta,
            seat_id=seat_id,
            repo=repo,
        )

    def _record_tool_result_findings(
        self,
        *,
        tr_report: Any,
        session_id: str,
        seat_id: str,
        repo: str,
    ) -> None:
        if tr_report.injections_detected <= 0:
            return
        action_taken = (
            "sanitized"
            if self.policy.tool_result_injection_mode == "sanitize"
            else "audited"
        )
        for finding in tr_report.findings:
            self.ledger.record_sentinel_finding(
                {
                    "session_id": session_id,
                    "seat_id": seat_id,
                    "repo": repo,
                    "kind": "tool_result_injection",
                    "severity": finding.severity,
                    "tool_name": finding.tool_call_id,
                    "summary": (
                        f"{'Sanitized' if action_taken == 'sanitized' else 'Detected'} "
                        f"indirect prompt injection in tool result '{finding.tool_call_id}' "
                        f"(rule={finding.rule}, protocol={finding.protocol}, "
                        f"sha256={finding.content_sha256[:12]})."
                    ),
                    "evidence": {
                        "tool_call_id": finding.tool_call_id,
                        "protocol": finding.protocol,
                        "rule": finding.rule,
                        "severity": finding.severity,
                        "char_len": finding.char_len,
                        "content_sha256": finding.content_sha256,
                        "action_taken": action_taken,
                    },
                }
            )

    def _record_tool_firewall_incidents(
        self,
        fw_report: Any,
        *,
        session_id: str,
        seat_id: str,
        repo: str,
        team: str = "default",
        role: str = "",
        policy: GuardrailPolicy | None = None,
        is_stream: bool = False,
    ) -> None:
        """Records blocked and audited ToolCallFirewall hits without conflating audit with block."""
        stream_tag = "streaming " if is_stream else ""
        for item in fw_report.blocked:
            meta: dict[str, Any] = {"tool_name": item.tool_name, "rule": item.rule}
            if is_stream:
                meta["stream"] = True
            summary = (
                f"Blocked dangerous {stream_tag}tool call '{item.tool_name}' "
                f"(rule={item.rule}): {item.preview}"
            )
            self.ledger.record_incident(
                session_id=session_id,
                kind="tool_call_blocked",
                severity=item.severity,
                summary=summary,
                meta=meta,
                seat_id=seat_id,
                repo=repo,
                team=team,
            )
            self._emit_security_event(
                "tool_call_blocked",
                severity=item.severity,
                session_id=session_id,
                seat_id=seat_id,
                team=team,
                role=role,
                repo=repo,
                summary=summary,
                policy=policy,
                details=meta,
            )
        for item in fw_report.audited:
            meta = {"tool_name": item.tool_name, "rule": item.rule}
            if is_stream:
                meta["stream"] = True
            self.ledger.record_incident(
                session_id=session_id,
                kind="tool_call_audited",
                severity=item.severity,
                summary=(
                    f"Audited dangerous {stream_tag}tool call '{item.tool_name}' "
                    f"(rule={item.rule}) without blocking."
                ),
                meta=meta,
                seat_id=seat_id,
                repo=repo,
                team=team,
            )

    async def _attempt_refusal_failover(
        self,
        *,
        request: Request,
        route: Any,
        outbound: dict[str, Any],
        upstream_url: str,
        incoming_provider: str,
        api_style: str,
        session_id: str,
        seat_id: str,
        repo: str,
        refusal_reason: str,
        streaming: bool = False,
        sticky_ttl_seconds: int | None = None,
    ) -> tuple[httpx.Response | None, Any, dict[str, str]]:
        """Attempts safeguard-refusal failover while guarding Ollama against untranslated non-OpenAI payloads."""
        assert self._client is not None
        explicit_fb = (self.policy.refusal_fallback_model or "").strip()
        if not explicit_fb and self.policy.cascade_mode == "off":
            return None, route, {}
        fb_provider = route.target_provider
        fb_model = explicit_fb or (same_family_fallback(route.target_model) or "")
        if fb_model.startswith("ollama:"):
            stateful_responses = (
                api_style == "responses" and self._is_stateful_responses_payload(outbound)
            )
            if incoming_provider != "openai" or stateful_responses:
                logger.warning(
                    "Skipping local Ollama refusal fallback '%s' for incompatible protocol=%s api_style=%s.",
                    fb_model,
                    incoming_provider,
                    api_style,
                )
                return None, route, {}
            fb_provider = "ollama"
            fb_model = fb_model.removeprefix("ollama:")
        if not fb_model or fb_model == route.target_model:
            return None, route, {}

        fb_payload = dict(outbound, model=fb_model)
        if fb_provider == "ollama":
            self._apply_local_speed_mode(fb_payload, api_style)
            fb_url = self._resolve_upstream(
                "ollama", incoming_provider, query="", api_style=api_style
            )
        else:
            fb_url = upstream_url
        fb_headers = self._forward_headers(request, fb_provider)
        encoded = json.dumps(fb_payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
        try:
            if streaming:
                fb_req = self._client.build_request("POST", fb_url, content=encoded, headers=fb_headers)
                fb_resp = await self._client.send(fb_req, stream=True)
                if fb_resp.status_code >= 400:
                    await fb_resp.aclose()
                    return None, route, {}
            else:
                fb_resp = await self._client.post(fb_url, content=encoded, headers=fb_headers)
                if fb_resp.status_code != 200:
                    return None, route, {}
        except Exception:
            return None, route, {}

        new_route = type(route)(
            original_model=route.original_model,
            target_model=fb_model,
            target_provider=fb_provider,
            reason="refusal_resilient_failover",
            cascaded=True,
        )
        mode_label = "streamed " if streaming else ""
        failover_summary = (
            f"Upstream safeguard halt ({refusal_reason}) on {mode_label}{route.original_model}; "
            f"gracefully failed over to {fb_provider}:{fb_model}"
            + ("." if streaming else " without crashing session.")
        )
        self.ledger.record_incident(
            session_id=session_id,
            kind="refusal_failover",
            severity="medium",
            summary=failover_summary,
            seat_id=seat_id,
            repo=repo,
        )
        self.ledger.record_sentinel_finding(
            {
                "session_id": session_id,
                "seat_id": seat_id,
                "repo": repo,
                "kind": "refusal_failover",
                "severity": "medium",
                "tool_name": "",
                "summary": (
                    f"Rescued {'SSE stream' if streaming else 'session'} from upstream safeguard halt "
                    f"({refusal_reason}) on {route.original_model} -> {fb_provider}:{fb_model}."
                ),
                "evidence": {
                    "original_model": route.original_model,
                    "fallback_model": f"{fb_provider}:{fb_model}",
                    "reason": refusal_reason,
                    "governance_profile": self.policy.governance_profile,
                },
                "is_demo": False,
            }
        )
        self._emit_security_event(
            "refusal_failover",
            severity="medium",
            session_id=session_id,
            seat_id=seat_id,
            repo=repo,
            summary=failover_summary,
            details={
                "original_model": route.original_model,
                "fallback_model": f"{fb_provider}:{fb_model}",
                "reason": refusal_reason,
            },
        )
        self._record_refusal_strike(
            session_id=session_id,
            original_model=route.original_model,
            fb_model=fb_model,
            fb_provider=fb_provider,
            ttl_seconds=(
                self.policy.refusal_sticky_ttl_seconds
                if sticky_ttl_seconds is None
                else sticky_ttl_seconds
            ),
        )
        return (
            fb_resp,
            new_route,
            {
                "X-CacheSurgeon-Route": f"{fb_provider}:{fb_model}",
                "X-CacheSurgeon-Failover": "refusal_to_fallback",
            },
        )

    async def _attempt_cascade_failover(
        self,
        *,
        request: Request,
        route: Any,
        outbound: dict[str, Any],
        upstream_url: str,
        incoming_provider: str,
        api_style: str,
        session_id: str,
        seat_id: str,
        repo: str,
        reason_kind: str,
        trigger_detail: str = "",
        streaming: bool = False,
    ) -> tuple[httpx.Response | None, Any, dict[str, str]]:
        """Attempts at most 1 same-family fallback and at most 1 local Ollama fallback."""
        assert self._client is not None

        async def _send_candidate(
            url: str, payload: dict[str, Any], hdrs: dict[str, str]
        ) -> httpx.Response | None:
            encoded = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
            try:
                if streaming:
                    req = self._client.build_request("POST", url, content=encoded, headers=hdrs)
                    resp = await self._client.send(req, stream=True)
                    if resp.status_code < 400:
                        return resp
                    await resp.aclose()
                    return None
                resp = await self._client.post(url, content=encoded, headers=hdrs)
                return resp if resp.status_code == 200 else None
            except Exception:
                return None

        # 1. Safe same-family downgrade (preserves prompt & tool schema semantics)
        if self.policy.cascade_mode in ("same_family", "auto"):
            sf_model = same_family_fallback(route.target_model)
            if sf_model and sf_model != route.target_model:
                sf_payload = dict(outbound, model=sf_model)
                sf_headers = self._forward_headers(request, route.target_provider)
                sf_resp = await _send_candidate(upstream_url, sf_payload, sf_headers)
                if sf_resp is not None:
                    if reason_kind == "overload":
                        route_reason = "overload_same_family_failover"
                        failover_hdr = "overload_same_family"
                        summary = (
                            f"Upstream overload ({trigger_detail}) on {route.original_model}; "
                            f"safely downgraded within same model family to {sf_model}."
                        )
                        meta = {
                            "original_model": route.original_model,
                            "target_model": sf_model,
                            "route_reason": route_reason,
                            "overload_reason": trigger_detail,
                        }
                    else:
                        route_reason = "429_same_family_failover"
                        failover_hdr = "429_same_family"
                        summary = (
                            f"Upstream 429 on {route.original_model}; safely downgraded "
                            f"within same model family to {sf_model}."
                        )
                        meta = None
                    new_route = type(route)(
                        original_model=route.original_model,
                        target_model=sf_model,
                        target_provider=route.target_provider,
                        reason=route_reason,
                        cascaded=True,
                    )
                    self.ledger.record_incident(
                        session_id=session_id,
                        kind="same_family_failover",
                        severity="medium",
                        summary=summary,
                        meta=meta,
                        seat_id=seat_id,
                        repo=repo,
                    )
                    return (
                        sf_resp,
                        new_route,
                        {
                            "X-CacheSurgeon-Route": f"{route.target_provider}:{sf_model}",
                            "X-CacheSurgeon-Failover": failover_hdr,
                        },
                    )

        # 2. Explicit opt-in local Ollama failover (only for stateless OpenAI requests)
        stateful_responses = (
            api_style == "responses" and self._is_stateful_responses_payload(outbound)
        )
        if (
            self.policy.cascade_mode in ("local_fallback", "auto")
            and incoming_provider == "openai"
            and not stateful_responses
        ):
            fallback_model = self.policy.local_fallback_model.removeprefix("ollama:")
            fallback_payload = dict(outbound, model=fallback_model)
            self._apply_local_speed_mode(fallback_payload, api_style)
            fb_url = self._resolve_upstream(
                "ollama", incoming_provider, query="", api_style=api_style
            )
            fb_headers = self._forward_headers(request, "ollama")
            fb_resp = await _send_candidate(fb_url, fallback_payload, fb_headers)
            if fb_resp is not None:
                if reason_kind == "overload":
                    route_reason = "overload_cloud_failover_to_local"
                    failover_hdr = "overload_to_local"
                    summary = (
                        f"Upstream overload ({trigger_detail}) for {route.original_model}; "
                        f"seamlessly failed over to local ollama:{fallback_model}."
                    )
                    meta = {
                        "original_model": route.original_model,
                        "target_model": fallback_model,
                        "route_reason": route_reason,
                        "overload_reason": trigger_detail,
                    }
                else:
                    route_reason = "429_cloud_failover_to_local"
                    failover_hdr = "429_to_local"
                    summary = (
                        f"Upstream returned 429 rate-limit for {route.original_model}; "
                        f"seamlessly failed over to local ollama:{fallback_model}."
                    )
                    meta = None
                new_route = type(route)(
                    original_model=route.original_model,
                    target_model=fallback_model,
                    target_provider="ollama",
                    reason=route_reason,
                    cascaded=True,
                )
                self.ledger.record_incident(
                    session_id=session_id,
                    kind="cloud_failover_to_local",
                    severity="medium",
                    summary=summary,
                    meta=meta,
                    seat_id=seat_id,
                    repo=repo,
                )
                return (
                    fb_resp,
                    new_route,
                    {
                        "X-CacheSurgeon-Route": f"ollama:{fallback_model}",
                        "X-CacheSurgeon-Failover": failover_hdr,
                    },
                )

        return None, route, {}

    async def handle_proxy_request(
        self,
        request: Request,
        incoming_provider: str,
        api_style: str | None = None,
    ) -> Response:
        assert self._client is not None
        effective_api_style = api_style or (
            "messages" if incoming_provider == "anthropic" else "chat_completions"
        )
        try:
            raw_payload = await request.json()
        except Exception as exc:
            raise HTTPException(status_code=400, detail="Malformed JSON request body.") from exc
        if not isinstance(raw_payload, dict):
            raise HTTPException(status_code=400, detail="Request body must be a JSON object.")
        session_id, has_explicit_session = self._request_session(request, raw_payload)
        cleanup_delegated = False
        try:
            response = await self._handle_proxy_request_inner(
                request=request,
                raw_payload=raw_payload,
                incoming_provider=incoming_provider,
                effective_api_style=effective_api_style,
                session_id=session_id,
                has_explicit_session=has_explicit_session,
            )
            cleanup_delegated = isinstance(response, StreamingResponse)
            return response
        finally:
            if not has_explicit_session and not cleanup_delegated:
                self.vault.clear_session(session_id)
                self.provenance_guard.clear_session(session_id)

    async def _handle_proxy_request_inner(
        self,
        *,
        request: Request,
        raw_payload: dict[str, Any],
        incoming_provider: str,
        effective_api_style: str,
        session_id: str,
        has_explicit_session: bool,
    ) -> Response:
        assert self._client is not None
        verified_principal: VerifiedPrincipal | None = getattr(
            request.state, "verified_principal", None
        )
        if verified_principal is not None:
            seat_id = verified_principal.seat_id
            team = verified_principal.team
            principal_role = verified_principal.role
            identity_verified = True
        else:
            seat_id = (request.headers.get("x-cachesurgeon-seat") or "default").strip() or "default"
            team = (request.headers.get("x-cachesurgeon-team") or "default").strip() or "default"
            principal_role = ""
            identity_verified = False
        repo = (request.headers.get("x-cachesurgeon-repo") or "").strip()
        route_header = request.headers.get("x-cachesurgeon-route")
        backend_header = request.headers.get("x-cachesurgeon-backend", "")
        region_header = request.headers.get("x-cachesurgeon-region", "")
        eff_policy = self._effective_policy_for_principal(verified_principal)
        t0 = time.perf_counter()

        requested_model = str(raw_payload.get("model") or "").strip()
        if verified_principal is not None and verified_principal.allowed_models:
            _, clean_req_model = detect_cloud_backend(
                requested_model, incoming_provider, backend_header
            )
            allowed_pats = verified_principal.allowed_models
            if requested_model not in allowed_pats and clean_req_model not in allowed_pats:
                if not any(
                    fnmatch.fnmatchcase(requested_model, pat)
                    or fnmatch.fnmatchcase(clean_req_model, pat)
                    for pat in allowed_pats
                ):
                    return JSONResponse(
                        status_code=403,
                        content={
                            "error": {
                                "type": "model_not_allowed",
                                "code": "model_not_allowed",
                                "message": (
                                    f"Model '{requested_model}' is not allowed for principal "
                                    f"'{verified_principal.subject}'."
                                ),
                            }
                        },
                    )

        # Unlabelled turns have private request state but retain the cumulative safety budget.
        principal = getattr(request.state, "proxy_principal", "")
        principal_key = f"{principal}:{seat_id}" if principal else seat_id
        tool_annotations = extract_mcp_tool_annotations(raw_payload)
        anonymous_budget = f"{principal}:default" if principal else "default"
        budget_session = session_id if has_explicit_session else anonymous_budget
        persisted_spend = 0.0
        persisted_tokens = 0
        if principal and verified_principal is None:
            label = budget_session.removeprefix(f"{principal}:")
            pending, persisted_spend = self.ledger.authenticated_budget(label, budget_session)
            if pending:
                return JSONResponse(status_code=409, content={"error": {
                    "type": "legacy_spend_unassigned",
                    "message": "Ask your gateway administrator to reconcile historical spend for this session.",
                }})
            if eff_policy.max_session_tokens > 0:
                persisted_tokens = self.ledger.session_tokens_for_budget(budget_session)

        persisted_seat_daily_spend = (
            self.ledger.rolling_seat_spend(seat_id, hours=24, principal_prefix=(principal if verified_principal is None else ""))
            if eff_policy.max_seat_daily_usd > 0
            else 0.0
        )

        # Team rolling 24h daily budget ceiling
        if eff_policy.circuit_breaker_enabled and eff_policy.max_team_daily_usd > 0:
            team_daily_spend = self.ledger.rolling_team_spend(team, hours=24)
            if team_daily_spend >= eff_policy.max_team_daily_usd:
                loop_saved_est = max(0.05, round(eff_policy.max_session_usd * 0.1, 4))
                reason = (
                    f"Team '{team}' daily spend (${team_daily_spend:.4f}) reached "
                    f"24h cap (${eff_policy.max_team_daily_usd:.2f})."
                )
                self.ledger.record_incident(
                    session_id=session_id,
                    kind="breaker_tripped",
                    severity="critical",
                    summary=reason,
                    meta={
                        "action": "trip",
                        "trip_reason": "team_daily_budget",
                        "team": team,
                        "team_daily_spend_usd": team_daily_spend,
                    },
                    seat_id=seat_id,
                    repo=repo,
                    team=team,
                )
                self.ledger.record_request(
                    {
                        "session_id": session_id,
                        "seat_id": seat_id,
                        "team": team,
                        "principal_role": principal_role,
                        "identity_verified": identity_verified,
                        "repo": repo,
                        "provider": incoming_provider,
                        "original_model": requested_model,
                        "target_model": requested_model,
                        "route_reason": "circuit_breaker_tripped",
                        "breaker_action": "trip",
                        "loop_saved_usd": loop_saved_est,
                    }
                )
                self._emit_security_event(
                    "breaker_tripped",
                    severity="critical",
                    session_id=session_id,
                    seat_id=seat_id,
                    team=team,
                    role=principal_role,
                    repo=repo,
                    summary=reason,
                    policy=eff_policy,
                    details={
                        "trip_reason": "team_daily_budget",
                        "team_daily_spend_usd": team_daily_spend,
                    },
                )
                self.broadcast({"type": "update", "snapshot": self.snapshot()})
                return JSONResponse(
                    status_code=429,
                    content={
                        "error": {
                            "type": "cachesurgeon_circuit_breaker",
                            "code": "team_daily_budget",
                            "trip_reason": "team_daily_budget",
                            "message": reason,
                            "session_id": session_id,
                            "seat_id": seat_id,
                            "team": team,
                            "team_daily_spend_usd": team_daily_spend,
                        }
                    },
                    headers={
                        "X-CacheSurgeon-Breaker": "tripped",
                        "X-CacheSurgeon-Breaker-Reason": "team_daily_budget",
                    },
                )

        # 1. Secret & PII Egress Firewall
        scrub_start = time.perf_counter()
        scrubbed_payload, secret_report = self.vault.scrub_payload(
            raw_payload,
            session_id=session_id,
            mode=eff_policy.secret_vault_mode,
            redact_pii=eff_policy.redact_pii,
        )
        scrub_ms = (time.perf_counter() - scrub_start) * 1000
        if secret_report.count > 0:
            sec_summary = (
                f"Scrubbed {secret_report.count} secret/PII match(es) "
                f"({', '.join(secret_report.categories)}) before upstream egress."
            )
            self.ledger.record_incident(
                session_id=session_id,
                kind="secret_redacted",
                severity="high",
                summary=sec_summary,
                meta={"categories": secret_report.categories, "count": secret_report.count},
                seat_id=seat_id,
                repo=repo,
                team=team,
            )
            self._emit_security_event(
                "secret_redacted",
                severity="high",
                session_id=session_id,
                seat_id=seat_id,
                team=team,
                role=principal_role,
                repo=repo,
                summary=sec_summary,
                policy=eff_policy,
                details={"categories": secret_report.categories, "count": secret_report.count},
            )

        # 2. Agent-Loop, Spend & Cache-Write Velocity Circuit Breaker
        cw_est = _estimate_request_cache_write_tokens(
            scrubbed_payload, incoming_provider, effective_api_style
        )
        cw_reservation_id = uuid4().hex
        checked_payload, verdict = self.breaker.evaluate(
            scrubbed_payload,
            session_id=budget_session,
            loop_session_id=session_id,
            enabled=eff_policy.circuit_breaker_enabled,
            action=eff_policy.breaker_action,
            repeat_threshold=eff_policy.loop_repeat_threshold,
            max_session_usd=eff_policy.max_session_usd,
            persisted_spend=persisted_spend,
            max_cache_write_tokens_per_window=eff_policy.max_cache_write_tokens_per_window,
            cache_write_window_seconds=eff_policy.cache_write_window_seconds,
            cache_write_enforcement_mode=eff_policy.cache_write_enforcement_mode,
            estimated_request_cache_write_tokens=cw_est,
            reservation_id=cw_reservation_id,
            principal_id=principal_key,
            max_requests_per_minute=eff_policy.max_requests_per_minute,
            max_usd_per_minute=eff_policy.max_usd_per_minute,
            max_seat_daily_usd=eff_policy.max_seat_daily_usd,
            persisted_seat_daily_spend=persisted_seat_daily_spend,
            max_session_tokens=eff_policy.max_session_tokens,
            persisted_tokens=persisted_tokens,
        )
        if verdict.triggered:
            inc_kind = "breaker_tripped" if verdict.action == "trip" else (
                "loop_pivoted" if verdict.action == "pivot" else "loop_warning"
            )
            inc_meta: dict[str, Any] = {
                "action": verdict.action,
                "repeats": verdict.repeat_count,
            }
            if verdict.action == "trip":
                inc_meta["trip_reason"] = verdict.trip_reason or "circuit_breaker_tripped"
            if verdict.cache_write_tier != "normal":
                inc_meta.update(
                    {
                        "cache_write_tier": verdict.cache_write_tier,
                        "cache_write_pct": verdict.cache_write_pct,
                        "cache_write_tokens_window": verdict.cache_write_tokens_window,
                        "cache_write_inflight_estimate": verdict.cache_write_inflight_estimate,
                    }
                )
            self.ledger.record_incident(
                session_id=session_id,
                kind=inc_kind,
                severity="critical" if verdict.action == "trip" else "medium",
                summary=verdict.reason,
                meta=inc_meta,
                seat_id=seat_id,
                repo=repo,
                team=team,
            )
            if verdict.action == "trip":
                loop_saved_est = max(0.05, round(eff_policy.max_session_usd * 0.1, 4))
                self.ledger.record_request(
                    {
                        "session_id": session_id,
                        "seat_id": seat_id,
                        "team": team,
                        "principal_role": principal_role,
                        "identity_verified": identity_verified,
                        "repo": repo,
                        "provider": incoming_provider,
                        "original_model": str(raw_payload.get("model", "")),
                        "target_model": str(raw_payload.get("model", "")),
                        "route_reason": "circuit_breaker_tripped",
                        "secrets_redacted": secret_report.count,
                        "breaker_action": "trip",
                        "loop_saved_usd": loop_saved_est,
                    }
                )
                self._emit_security_event(
                    "breaker_tripped",
                    severity="critical",
                    session_id=session_id,
                    seat_id=seat_id,
                    team=team,
                    role=principal_role,
                    repo=repo,
                    summary=verdict.reason,
                    policy=eff_policy,
                    details=inc_meta,
                )
                self.broadcast({"type": "update", "snapshot": self.snapshot()})
                if not has_explicit_session:
                    self.vault.clear_session(session_id)
                    self.provenance_guard.clear_session(session_id)
                trip_headers = {"X-CacheSurgeon-Breaker": "tripped"}
                if verdict.trip_reason:
                    trip_headers["X-CacheSurgeon-Breaker-Reason"] = verdict.trip_reason
                if verdict.cache_write_tier != "normal":
                    trip_headers["X-CacheSurgeon-Cache-Write-Tier"] = verdict.cache_write_tier
                return JSONResponse(
                    status_code=429,
                    content={
                        "error": {
                            "type": "cachesurgeon_circuit_breaker",
                            "code": verdict.trip_reason or "circuit_breaker_tripped",
                            "trip_reason": verdict.trip_reason or "circuit_breaker_tripped",
                            "message": verdict.reason,
                            "session_id": session_id,
                            "seat_id": seat_id,
                            "team": team,
                            "session_spend_usd": verdict.session_spend_usd,
                            "session_tokens": verdict.session_tokens,
                            "seat_daily_spend_usd": verdict.seat_daily_spend_usd,
                            "requests_per_minute": verdict.requests_per_minute,
                            "usd_per_minute": verdict.usd_per_minute,
                        }
                    },
                    headers=trip_headers,
                )

        release_delegated = False
        try:
            self._record_cache_write_velocity_incident(
                budget_session=budget_session,
                session_id=session_id,
                verdict=verdict,
                seat_id=seat_id,
                repo=repo,
            )

            # 2.5 Sentinel In-Flight Guards (MUST observe COMPLETE unmodified tool results BEFORE Step 2.75!)
            session_guard = ToolRugPullGuard(ledger=self.ledger, session_id=session_id)
            checked_payload, drift_verdicts = session_guard.inspect_tools(
                checked_payload,
                provider=incoming_provider,
                mode=self.policy.rug_pull_mode if self.policy.sentinel_enabled else "off",
                auto_repin_benign=self.policy.sentinel_auto_repin_benign,
            )
            if self.policy.sentinel_enabled:
                for dv in drift_verdicts:
                    if dv.action_taken == "quarantined":
                        qp_summary = (
                            f"Quarantined MCP rug pull on '{dv.tool_name}' "
                            f"(risk={dv.risk_score:.2f}, reasons={', '.join(dv.reasons)})."
                        )
                        self.ledger.record_sentinel_finding(
                            {
                                "session_id": session_id,
                                "seat_id": seat_id,
                                "team": team,
                                "repo": repo,
                                "kind": "rug_pull_quarantined",
                                "severity": "critical",
                                "tool_name": dv.tool_name,
                                "summary": qp_summary,
                                "evidence": dv.to_dict(),
                            }
                        )
                        self._emit_security_event(
                            "rug_pull_quarantined",
                            severity="critical",
                            session_id=session_id,
                            seat_id=seat_id,
                            team=team,
                            role=principal_role,
                            repo=repo,
                            summary=qp_summary,
                            policy=eff_policy,
                            details=dv.to_dict(),
                        )
                    elif dv.action_taken == "auto_repinned":
                        self.ledger.record_sentinel_finding(
                            {
                                "session_id": session_id,
                                "seat_id": seat_id,
                                "repo": repo,
                                "kind": "rug_pull_auto_repinned",
                                "severity": "info",
                                "tool_name": dv.tool_name,
                                "summary": (
                                    f"Auto-re-pinned benign edit on '{dv.tool_name}' (risk={dv.risk_score:.2f})."
                                ),
                                "evidence": dv.to_dict(),
                            }
                        )
                    elif dv.action_taken == "audited":
                        self.ledger.record_sentinel_finding(
                            {
                                "session_id": session_id,
                                "seat_id": seat_id,
                                "repo": repo,
                                "kind": "rug_pull_quarantined",
                                "severity": "high",
                                "tool_name": dv.tool_name,
                                "summary": (
                                    f"Audited suspicious MCP drift on '{dv.tool_name}' "
                                    f"(risk={dv.risk_score:.2f}, reasons={', '.join(dv.reasons)})."
                                ),
                                "evidence": dv.to_dict(),
                            }
                        )
                self.schema_tax.observe_request_tools(checked_payload, provider=incoming_provider, session_id=session_id)
                self.provenance_guard.observe_request(
                    checked_payload, provider=incoming_provider, session_id=session_id
                )

            # 2.75 Structure-Aware Tool-Result Compactor & Indirect Injection Surgeon
            checked_payload, tr_report = self.tool_result_surgeon.process(
                checked_payload,
                provider=incoming_provider,
                api_style=effective_api_style,
                compaction_mode=eff_policy.tool_result_compaction_mode,
                max_chars=eff_policy.tool_result_max_chars,
                injection_mode=eff_policy.tool_result_injection_mode,
                trailing_only=eff_policy.tool_result_compact_trailing_only,
            )
            self._record_tool_result_findings(
                tr_report=tr_report,
                session_id=session_id,
                seat_id=seat_id,
                repo=repo,
            )

            # 3. Active Prefix-Cache Surgeon
            canon_start = time.perf_counter()
            healed_payload, heal_report = self.surgeon.heal(
                checked_payload,
                provider=incoming_provider,
                session_id=session_id,
                enabled=eff_policy.prefix_surgeon_enabled,
                relocate_timestamps=eff_policy.relocate_timestamps,
                inject_anthropic_cache_control=eff_policy.inject_anthropic_cache_control,
                api_style=effective_api_style,
                schema_pruning_mode=eff_policy.schema_pruning_mode,
                tool_allowlist=eff_policy.tool_allowlist,
                tool_denylist=eff_policy.tool_denylist,
                schema_compact_descriptions=eff_policy.schema_compact_descriptions,
                schema_description_max_chars=eff_policy.schema_description_max_chars,
            )
            tr_tokens_saved = (
                tr_report.estimated_tokens_saved
                if eff_policy.tool_result_compaction_mode == "compact"
                else 0
            )
            schema_tokens_saved = (
                heal_report.estimated_schema_tokens_pruned
                + heal_report.estimated_description_tokens_saved
            )

            canon_ms = (time.perf_counter() - canon_start) * 1000

            # 4. Smart Cascade & Cloud Backend Routing
            route = self.router.decide(
                healed_payload,
                incoming_provider=incoming_provider,
                cascade_mode=eff_policy.cascade_mode,
                cheap_cascade_model=eff_policy.cheap_cascade_model,
                local_fallback_model=eff_policy.local_fallback_model,
                route_header=route_header,
            )
            backend, clean_model = detect_cloud_backend(
                route.target_model, route.target_provider, backend_header
            )
            is_cloud_adapter = backend in ("bedrock", "vertex", "gemini")

            # Proactive latched-refusal sticky failover (avoids wasting turns on bricked threads)
            sticky_failover_header = ""
            if (
                has_explicit_session
                and eff_policy.failover_on_refusal
                and eff_policy.refusal_sticky_threshold > 0
                and not is_cloud_adapter
                and route.target_provider != "ollama"
            ):
                sticky_target = self._get_sticky_refusal_route(
                    session_id,
                    route.original_model,
                    eff_policy.refusal_sticky_threshold,
                )
                if sticky_target is not None:
                    st_model, st_provider = sticky_target
                    stateful_responses = (
                        effective_api_style == "responses"
                        and self._is_stateful_responses_payload(healed_payload)
                    )
                    ollama_incompatible = st_provider == "ollama" and (
                        incoming_provider != "openai" or stateful_responses
                    )
                    if st_model and st_model != route.target_model and not ollama_incompatible:
                        route = type(route)(
                            original_model=route.original_model,
                            target_model=st_model,
                            target_provider=st_provider or route.target_provider,
                            reason="refusal_sticky_failover",
                            cascaded=True,
                        )
                        backend, clean_model = detect_cloud_backend(
                            route.target_model, route.target_provider, backend_header
                        )
                        is_cloud_adapter = backend in ("bedrock", "vertex", "gemini")
                        sticky_failover_header = "refusal_sticky_failover"

            model_switch_warning = False
            if has_explicit_session and self._check_model_switch_warning(session_id, requested_model):
                model_switch_warning = True
                if "model_switch_cache_bust_warning" not in heal_report.fixes_applied:
                    heal_report.fixes_applied.append("model_switch_cache_bust_warning")

            outbound = dict(healed_payload)
            outbound["model"] = clean_model if is_cloud_adapter else route.target_model

            # Apply Ollama local speed optimization & Chat Completions usage streaming
            if backend == "ollama":
                self._apply_local_speed_mode(outbound, effective_api_style)
            if (
                outbound.get("stream")
                and effective_api_style == "chat_completions"
                and not is_cloud_adapter
            ):
                stream_opts = dict(outbound.get("stream_options") or {})
                stream_opts["include_usage"] = True
                outbound["stream_options"] = stream_opts

            pinned_region = ""
            if backend in ("bedrock", "vertex"):
                pinned_region = self.region_router.resolve_region(
                    session_id,
                    backend,
                    default_region=(
                        self.settings.bedrock_region
                        if backend == "bedrock"
                        else self.settings.vertex_region
                    ),
                    regions=(
                        self.settings.bedrock_regions
                        if backend == "bedrock"
                        else self.settings.vertex_regions
                    ),
                    preferred_region=region_header,
                )

            headers = self._forward_headers(
                request,
                "anthropic" if backend in ("bedrock", "vertex") else route.target_provider,
            )
            compat_fixes: list[str] = []
            if eff_policy.compat_normalizer_enabled:
                outbound, headers, compat_report = self.compat_normalizer.normalize(
                    outbound,
                    headers,
                    backend=backend,
                    model=clean_model if is_cloud_adapter else route.target_model,
                    api_style=effective_api_style,
                )
                compat_fixes = list(compat_report.fixes)

            inbound_hdrs = self._inbound_headers_sanitized(request)
            if "anthropic-beta" in {k.lower() for k in headers}:
                norm_beta = next(v for k, v in headers.items() if k.lower() == "anthropic-beta")
                inbound_hdrs = {
                    k: v for k, v in inbound_hdrs.items() if k.lower() != "anthropic-beta"
                }
                inbound_hdrs["anthropic-beta"] = norm_beta
            else:
                inbound_hdrs = {
                    k: v for k, v in inbound_hdrs.items() if k.lower() != "anthropic-beta"
                }

            effective_usage_provider = incoming_provider
            is_vertex_gemini = False
            vertex_clean_model = clean_model
            if backend == "bedrock":
                upstream_url, headers, bedrock_body, bedrock_model_id = build_bedrock_request(
                    model=clean_model,
                    payload=outbound,
                    region=pinned_region,
                    endpoint=self.settings.bedrock_endpoint,
                    bearer_token=self.settings.bedrock_bearer_token,
                    access_key=self.settings.aws_access_key_id,
                    secret_key=self.settings.aws_secret_access_key,
                    session_token=self.settings.aws_session_token,
                    inbound_headers=inbound_hdrs,
                    stream=bool(outbound.get("stream")),
                )
                serialized = json.dumps(
                    bedrock_body, separators=(",", ":"), ensure_ascii=False
                ).encode("utf-8")
                effective_usage_provider = "anthropic"
                route_label = f"bedrock:{clean_model}"
            elif backend == "vertex":
                upstream_url, headers, vertex_body, vertex_clean_model = build_vertex_request(
                    model=clean_model,
                    payload=outbound,
                    project=self.settings.vertex_project,
                    region=pinned_region,
                    endpoint=self.settings.vertex_endpoint,
                    access_token=self.settings.vertex_access_token,
                    inbound_headers=inbound_hdrs,
                    stream=bool(outbound.get("stream")),
                )
                serialized = json.dumps(
                    vertex_body, sort_keys=True, ensure_ascii=False
                ).encode("utf-8")
                is_vertex_gemini = (
                    "gemini" in vertex_clean_model.lower()
                    or "/publishers/google/" in upstream_url
                )
                if not is_vertex_gemini:
                    effective_usage_provider = "anthropic"
                route_label = f"vertex:{vertex_clean_model}"
            elif backend == "gemini":
                upstream_url, headers, gemini_body = build_gemini_request(
                    model=clean_model,
                    payload=outbound,
                    upstream=self.settings.gemini_upstream,
                    api_key=self.settings.gemini_api_key,
                    inbound_headers=inbound_hdrs,
                    stream=bool(outbound.get("stream")),
                )
                serialized = json.dumps(
                    gemini_body, sort_keys=True, ensure_ascii=False
                ).encode("utf-8")
                route_label = f"gemini:{clean_model}"
            else:
                upstream_url = self._resolve_upstream(
                    route.target_provider,
                    incoming_provider,
                    query=request.url.query,
                    api_style=effective_api_style,
                )
                serialized = json.dumps(outbound, sort_keys=True, ensure_ascii=False).encode("utf-8")
                route_label = f"{route.target_provider}:{route.target_model}"

            auth_scope = self._auth_scope_fingerprint(request)
            prefix_iso_hash, requested_ttl, projection_supported = extract_cache_isolation_hash(
                outbound, incoming_provider, api_style=effective_api_style
            )
            if "normalized_anthropic_ttl_order" in heal_report.fixes_applied:
                projection_supported = False
            overhead_ms = round((time.perf_counter() - t0) * 1000, 2)

            resp_headers = {
                "X-CacheSurgeon-Prefix-Hash": heal_report.healed_prefix_hash,
                "X-CacheSurgeon-Fixes": ",".join(heal_report.fixes_applied) or "none",
                "X-CacheSurgeon-Secrets-Redacted": str(secret_report.count),
                "X-CacheSurgeon-Breaker": verdict.action,
                "X-CacheSurgeon-Route": route_label,
                "X-CacheSurgeon-Overhead-Ms": str(overhead_ms),
            }
            if pinned_region:
                resp_headers["X-CacheSurgeon-Region"] = pinned_region
            if compat_fixes:
                resp_headers["X-CacheSurgeon-Compat-Fixes"] = ",".join(compat_fixes)
            if verdict.cache_write_tier != "normal":
                resp_headers["X-CacheSurgeon-Cache-Write-Tier"] = verdict.cache_write_tier
            if tr_report.compacted_count > 0:
                resp_headers["X-CacheSurgeon-Tool-Results-Compacted"] = str(tr_report.compacted_count)
                if tr_report.estimated_tokens_saved > 0:
                    resp_headers["X-CacheSurgeon-Tool-Result-Tokens-Saved"] = str(
                        tr_report.estimated_tokens_saved
                    )
            if tr_report.injections_detected > 0:
                resp_headers["X-CacheSurgeon-Injections-Detected"] = str(tr_report.injections_detected)
            if tr_report.injections_sanitized > 0:
                resp_headers["X-CacheSurgeon-Injections-Sanitized"] = str(tr_report.injections_sanitized)
            if heal_report.pruned_tools:
                resp_headers["X-CacheSurgeon-Tools-Pruned"] = str(len(heal_report.pruned_tools))
            if schema_tokens_saved > 0:
                resp_headers["X-CacheSurgeon-Schema-Tokens-Pruned"] = str(schema_tokens_saved)

            if self.policy.sentinel_enabled:
                resp_headers["X-CacheSurgeon-Sentinel-Receipt"] = self.sentinel_verifier.request_receipt(
                    session_id, heal_report.healed_prefix_hash, checked_payload.get("tools", [])
                )

            async def _approval_handler(tool_name: str, rule: str, sev: str, preview: str) -> bool:
                approved, rec = await self.approval_queue.request_approval(
                    session_id=session_id,
                    seat_id=seat_id,
                    repo=repo,
                    tool_name=tool_name,
                    rule=rule,
                    severity=sev,
                    preview=preview,
                    timeout_seconds=self.policy.approval_timeout_seconds,
                )
                if approved:
                    inc_kind = "tool_call_approved"
                    inc_sev = "info"
                    inc_summary = f"Approved gated tool call '{tool_name}' (rule={rule})."
                elif rec.status == "timed_out":
                    inc_kind = "tool_call_approval_timeout"
                    inc_sev = "high"
                    inc_summary = f"Timed out waiting for approval of tool call '{tool_name}' (rule={rule}); denied."
                else:
                    inc_kind = "tool_call_approval_denied"
                    inc_sev = "medium"
                    inc_summary = f"Denied gated tool call '{tool_name}' (rule={rule})."
                self.ledger.record_incident(
                    session_id=session_id,
                    kind=inc_kind,
                    severity=inc_sev,
                    summary=inc_summary,
                    meta={
                        "approval_id": rec.approval_id,
                        "tool_name": tool_name,
                        "rule": rule,
                        "status": rec.status,
                    },
                    seat_id=seat_id,
                    repo=repo,
                )
                return approved

            observer = None
            if self.policy.sentinel_enabled and route.target_provider == "anthropic":
                observer = AnthropicEventObserver(
                    self.sentinel_verifier, session_id, await request.body(), bool(outbound.get("stream"))
                )

            if outbound.get("stream"):
                responses_telemetry = None
                if effective_api_style == "responses":
                    responses_telemetry = {
                        "redaction_count": secret_report.count,
                        "rule_hits": secret_report.categories,
                        "canonicalization_ms": round(canon_ms, 3),
                        "scrub_ms": round(scrub_ms, 3),
                        "request_sha256": hashlib.sha256(serialized).hexdigest(),
                    }
                if sticky_failover_header:
                    resp_headers["X-CacheSurgeon-Failover"] = sticky_failover_header
                if model_switch_warning:
                    resp_headers["X-CacheSurgeon-Cache-Warning"] = "model_switch_cache_bust"
                response = await self._stream_upstream(
                    request=request,
                    upstream_url=upstream_url,
                    headers=headers,
                    outbound=outbound,
                    body=serialized,
                    resp_headers=resp_headers,
                    session_id=session_id,
                    incoming_provider=incoming_provider,
                    api_style=effective_api_style,
                    route=route,
                    heal_report=heal_report,
                    secret_report_count=secret_report.count,
                    responses_telemetry=responses_telemetry,
                    verdict_action=verdict.action,
                    overhead_ms=overhead_ms,
                    t0=t0,
                    observer=observer,
                    budget_session=budget_session,
                    reservation_id=cw_reservation_id,
                    auth_scope=auth_scope,
                    prefix_iso_hash=prefix_iso_hash,
                    requested_ttl=requested_ttl,
                    has_explicit_session=has_explicit_session,
                    projection_supported=projection_supported,
                    seat_id=seat_id,
                    repo=repo,
                    principal_key=principal_key,
                    tool_annotations=tool_annotations,
                    approval_handler=_approval_handler,
                    tool_result_tokens_saved=tr_tokens_saved,
                    schema_tokens_saved=schema_tokens_saved,
                    team=team,
                    principal_role=principal_role,
                    identity_verified=identity_verified,
                    backend=backend,
                    region=pinned_region,
                    compat_fixes=compat_fixes,
                    eff_policy=eff_policy,
                    usage_provider=effective_usage_provider,
                    cloud_model_name=clean_model,
                    cloud_inbound_headers=inbound_hdrs,
                )
                release_delegated = isinstance(response, StreamingResponse)
                return response

            # Non-streaming request with safe same-family downgrade first, then opt-in local failover
            try:
                upstream_resp = await self._client.post(upstream_url, content=serialized, headers=headers)
            except httpx.TimeoutException as exc:
                raise HTTPException(status_code=504, detail="Upstream provider request timed out.") from exc
            except httpx.HTTPError as exc:
                raise HTTPException(status_code=502, detail=f"Upstream provider error: {exc}") from exc
            effective_route = route
            # Sticky region failover retry once for Bedrock/Vertex on 429/503/529
            if (
                backend in ("bedrock", "vertex")
                and upstream_resp.status_code in (429, 503, 529)
            ):
                region_pool = (
                    self.settings.bedrock_regions
                    if backend == "bedrock"
                    else self.settings.vertex_regions
                )
                alt_region = self.region_router.failover_region(session_id, backend, region_pool)
                if alt_region and alt_region != pinned_region:
                    if backend == "bedrock":
                        alt_url, alt_hdrs, alt_body, _ = build_bedrock_request(
                            model=clean_model,
                            payload=outbound,
                            region=alt_region,
                            endpoint=self.settings.bedrock_endpoint,
                            bearer_token=self.settings.bedrock_bearer_token,
                            access_key=self.settings.aws_access_key_id,
                            secret_key=self.settings.aws_secret_access_key,
                            session_token=self.settings.aws_session_token,
                            inbound_headers=inbound_hdrs,
                            stream=False,
                        )
                        alt_bytes = json.dumps(alt_body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                    else:
                        alt_url, alt_hdrs, alt_body, _ = build_vertex_request(
                            model=clean_model,
                            payload=outbound,
                            project=self.settings.vertex_project,
                            region=alt_region,
                            endpoint=self.settings.vertex_endpoint,
                            access_token=self.settings.vertex_access_token,
                            inbound_headers=inbound_hdrs,
                            stream=False,
                        )
                        alt_bytes = json.dumps(alt_body, sort_keys=True, ensure_ascii=False).encode("utf-8")
                    try:
                        upstream_resp = await self._client.post(alt_url, content=alt_bytes, headers=alt_hdrs)
                        pinned_region = alt_region
                        resp_headers["X-CacheSurgeon-Region"] = alt_region
                    except httpx.HTTPError:
                        pass
            if upstream_resp.status_code == 429 and not is_cloud_adapter and route.target_provider != "ollama":
                fb_resp, fb_route, fb_headers = await self._attempt_cascade_failover(
                    request=request,
                    route=route,
                    outbound=outbound,
                    upstream_url=upstream_url,
                    incoming_provider=incoming_provider,
                    api_style=effective_api_style,
                    session_id=session_id,
                    seat_id=seat_id,
                    repo=repo,
                    reason_kind="429",
                    streaming=False,
                )
                if fb_resp is not None:
                    upstream_resp = fb_resp
                    effective_route = fb_route
                    resp_headers.update(fb_headers)
            elif (
                upstream_resp.status_code in (500, 502, 503, 529)
                and not is_cloud_adapter
                and route.target_provider != "ollama"
                and eff_policy.failover_on_overload
                and eff_policy.cascade_mode != "off"
            ):
                is_ov, ov_reason = is_upstream_overload(
                    upstream_resp.status_code,
                    upstream_resp.content,
                    provider=route.target_provider,
                )
                if is_ov:
                    fb_resp, fb_route, fb_headers = await self._attempt_cascade_failover(
                        request=request,
                        route=route,
                        outbound=outbound,
                        upstream_url=upstream_url,
                        incoming_provider=incoming_provider,
                        api_style=effective_api_style,
                        session_id=session_id,
                        seat_id=seat_id,
                        repo=repo,
                        reason_kind="overload",
                        trigger_detail=ov_reason,
                        streaming=False,
                    )
                    if fb_resp is not None:
                        upstream_resp = fb_resp
                        effective_route = fb_route
                        resp_headers.update(fb_headers)

            # Refusal-resilient failover: rescue authorized sessions from upstream 400/403 safeguard halts
            if eff_policy.failover_on_refusal and not is_cloud_adapter and route.target_provider != "ollama":
                is_refusal, refusal_reason = is_upstream_safeguard_refusal(
                    upstream_resp.status_code, upstream_resp.content
                )
                if is_refusal:
                    fb_resp, fb_route, fb_headers = await self._attempt_refusal_failover(
                        request=request,
                        route=route,
                        outbound=outbound,
                        upstream_url=upstream_url,
                        incoming_provider=incoming_provider,
                        api_style=effective_api_style,
                        session_id=session_id,
                        seat_id=seat_id,
                        repo=repo,
                        refusal_reason=refusal_reason,
                        streaming=False,
                        sticky_ttl_seconds=eff_policy.refusal_sticky_ttl_seconds,
                    )
                    if fb_resp is not None:
                        upstream_resp = fb_resp
                        effective_route = fb_route
                        resp_headers.update(fb_headers)

            total_ms = round((time.perf_counter() - t0) * 1000)
            raw_text = upstream_resp.text
            should_rehydrate = eff_policy.secret_vault_mode == "reversible" and (
                secret_report.count > 0 or self.vault.has_session_tokens(session_id)
            )

            try:
                resp_json = json.loads(raw_text)
            except json.JSONDecodeError:
                resp_json = {}

            # Translate native Gemini / Vertex Gemini GenerateContent responses back to OpenAI Chat format
            if (
                (backend == "gemini" or is_vertex_gemini)
                and effective_api_style == "chat_completions"
                and upstream_resp.status_code == 200
                and isinstance(resp_json, dict)
                and "candidates" in resp_json
            ):
                resp_json = gemini_response_to_openai_chat(
                    resp_json, vertex_clean_model if is_vertex_gemini else clean_model
                )
                raw_text = json.dumps(resp_json, ensure_ascii=False)

            if (
                eff_policy.failover_on_refusal
                and not is_cloud_adapter
                and effective_route.target_provider != "ollama"
                and upstream_resp.status_code == 200
                and isinstance(resp_json, dict)
            ):
                is_ref200, ref200_reason = is_http200_json_refusal(
                    resp_json, incoming_provider, api_style=effective_api_style
                )
                if is_ref200:
                    if observer is not None and resp_json.get("stop_reason") == "refusal":
                        observer.observe(upstream_resp, resp_json)
                    fb_resp, fb_route, fb_headers = await self._attempt_refusal_failover(
                        request=request,
                        route=effective_route,
                        outbound=outbound,
                        upstream_url=upstream_url,
                        incoming_provider=incoming_provider,
                        api_style=effective_api_style,
                        session_id=session_id,
                        seat_id=seat_id,
                        repo=repo,
                        refusal_reason=ref200_reason,
                        streaming=False,
                        sticky_ttl_seconds=eff_policy.refusal_sticky_ttl_seconds,
                    )
                    if fb_resp is not None:
                        upstream_resp = fb_resp
                        effective_route = fb_route
                        resp_headers.update(fb_headers)
                        raw_text = upstream_resp.text
                        try:
                            resp_json = json.loads(raw_text)
                        except json.JSONDecodeError:
                            resp_json = {}

            if observer is not None:
                if upstream_resp.status_code >= 400:
                    observer.observe_http_error(upstream_resp)
                elif isinstance(resp_json, dict) and resp_json.get("stop_reason") == "refusal":
                    observer.observe(upstream_resp, resp_json)

            # 5. In-Flight Tool-Call / MCP Execution Firewall + Sentinel Provenance Guard
            # Inspect un-rehydrated resp_json with rehydrate_fn so incident previews never store plaintext secrets
            prov_alerts_nonstream: list[Any] = []
            observed_tool_calls_nonstream: list[str] = []

            def _nonstream_extra_inspector(tool_name: str, args_str: str) -> tuple[str, str] | None:
                if tool_name:
                    observed_tool_calls_nonstream.append(tool_name)
                if not self.policy.sentinel_enabled or self.policy.provenance_guard_mode == "off":
                    return None
                alert = self.provenance_guard.inspect_tool_call(session_id, tool_name, args_str)
                if alert is not None:
                    prov_alerts_nonstream.append(alert)
                    if self.policy.provenance_guard_mode == "block":
                        return alert.rule, alert.severity
                return None

            firewall = ToolCallFirewall(
                self.ledger.quarantined_tool_names(session_id),
                policy_pack=self.policy_pack,
                read_only_mode=eff_policy.read_only_mode,
                tool_annotations=tool_annotations,
            )
            resp_json, fw_report = await firewall.inspect_response_async(
                resp_json,
                provider=effective_usage_provider,
                mode=eff_policy.tool_firewall_mode,
                extra_inspector=_nonstream_extra_inspector if eff_policy.sentinel_enabled else None,
                extra_inspector_mode=eff_policy.provenance_guard_mode if eff_policy.sentinel_enabled else "off",
                api_style=effective_api_style,
                rehydrate_fn=(
                    (lambda s: self.vault.rehydrate_text(s, session_id))
                    if should_rehydrate
                    else None
                ),
                approval_handler=_approval_handler,
            )
            if self.policy.sentinel_enabled:
                self.schema_tax.observe_tool_calls(
                    observed_tool_calls_nonstream
                    or _extract_response_tool_names(
                        resp_json, incoming_provider, api_style=effective_api_style
                    ),
                    session_id=session_id,
                )
                prov_verb = "Blocked" if self.policy.provenance_guard_mode == "block" else "Audited"
                for alert in prov_alerts_nonstream:
                    self.ledger.record_sentinel_finding(
                        {
                            "session_id": session_id,
                            "seat_id": seat_id,
                            "repo": repo,
                            "kind": "provenance_exfil_blocked",
                            "severity": alert.severity,
                            "tool_name": alert.tool_name,
                            "summary": (
                                f"{prov_verb} {alert.transform_type} secret exfiltration via "
                                f"'{alert.tool_name}' (rule={alert.rule})."
                            ),
                            "evidence": alert.to_dict(),
                        }
                    )
            if fw_report.blocked_count > 0:
                raw_text = json.dumps(resp_json, ensure_ascii=False)
                resp_headers["X-CacheSurgeon-Tools-Blocked"] = str(fw_report.blocked_count)
            if fw_report.audited_count > 0:
                resp_headers["X-CacheSurgeon-Tools-Audited"] = str(fw_report.audited_count)
            if fw_report.approved_count > 0:
                resp_headers["X-CacheSurgeon-Tools-Approved"] = str(fw_report.approved_count)
            self._record_tool_firewall_incidents(
                fw_report,
                session_id=session_id,
                seat_id=seat_id,
                repo=repo,
                team=team,
                role=principal_role,
                policy=eff_policy,
                is_stream=False,
            )
            if should_rehydrate:
                raw_text = self.vault.rehydrate_text(raw_text, session_id, json_escape=True)

            um = _extract_usage_metrics(
                resp_json, effective_usage_provider, api_style=effective_api_style
            )
            now_ts = self._clock()
            ttl_s = 3600 if requested_ttl == "1h" else (300 if incoming_provider == "anthropic" else 600)
            if self.policy.ttl_warmer_enabled:
                if um.usage_observed and um.prompt_tokens > 0:
                    self.ttl_warmer.observe(
                        session_id=session_id,
                        provider=effective_route.target_provider,
                        model=effective_route.target_model,
                        prefix_tokens=um.prompt_tokens,
                        ttl_seconds=ttl_s,
                        now_ts=now_ts,
                    )
                prefix_key = (
                    f"{session_id}|{effective_route.target_provider}|{effective_route.target_model}|"
                    f"{effective_route.reason}|{auth_scope}|{prefix_iso_hash}"
                )
                projection_eligible = (
                    has_explicit_session
                    and projection_supported
                    and requested_ttl in ("5m", "1h")
                    and um.cache_creation_unknown_tokens == 0
                    and not (um.cache_creation_5m_tokens > 0 and um.cache_creation_1h_tokens > 0)
                )
                self.ttl_analyzer.observe(
                    provider=effective_route.target_provider,
                    model=effective_route.target_model,
                    prefix_key=prefix_key,
                    input_tokens=um.input_tokens,
                    cache_read_tokens=um.cached_tokens,
                    cache_creation_5m_tokens=um.cache_creation_5m_tokens,
                    cache_creation_1h_tokens=um.cache_creation_1h_tokens,
                    cache_creation_unknown_tokens=um.cache_creation_unknown_tokens,
                    usage_observed=um.usage_observed,
                    projection_eligible=projection_eligible,
                    now_ts=now_ts,
                )

            assumed_unhealed_cached = 0 if heal_report.cache_miss_prevented else um.cached_tokens
            raw_usd, actual_usd, saved_usd = estimate_costs(
                model=effective_route.target_model,
                prompt_tokens=um.prompt_tokens,
                cached_tokens=um.cached_tokens,
                completion_tokens=um.completion_tokens,
                assumed_unhealed_cached_tokens=assumed_unhealed_cached,
                original_model=effective_route.original_model,
                cache_creation_5m_tokens=um.cache_creation_5m_tokens,
                cache_creation_1h_tokens=um.cache_creation_1h_tokens,
            )
            if sticky_failover_header:
                resp_headers["X-CacheSurgeon-Failover"] = sticky_failover_header
            if model_switch_warning:
                resp_headers["X-CacheSurgeon-Cache-Warning"] = "model_switch_cache_bust"
            if (
                upstream_resp.status_code == 200
                and isinstance(resp_json, dict)
                and not is_cloud_adapter
                and effective_route.target_provider != "ollama"
            ):
                served_model = str(resp_json.get("model") or "").strip()
                if served_model:
                    is_mismatch, req_key, served_key = _detect_silent_model_mismatch(
                        effective_route.target_model, served_model
                    )
                    if is_mismatch:
                        resp_headers["X-CacheSurgeon-Upstream-Model-Mismatch"] = f"{req_key}->{served_key}"
                        self._record_silent_model_downgrade(
                            session_id=session_id,
                            seat_id=seat_id,
                            repo=repo,
                            team=team,
                            role=principal_role,
                            requested_model=effective_route.target_model,
                            served_model=served_model,
                            req_key=req_key,
                            served_key=served_key,
                            streaming=False,
                        )
            self.breaker.record_spend(budget_session, actual_usd, principal_id=principal_key)
            if um.usage_observed and (um.prompt_tokens + um.completion_tokens) > 0:
                self.breaker.record_tokens(budget_session, um.prompt_tokens + um.completion_tokens)
            if um.cache_creation_tokens > 0:
                self.breaker.record_cache_write(
                    budget_session,
                    um.cache_creation_tokens,
                    window_seconds=self.policy.cache_write_window_seconds,
                )

            req_id = self.ledger.record_request(
                {
                    "session_id": session_id,
                    "seat_id": seat_id,
                    "team": team,
                    "principal_role": principal_role,
                    "identity_verified": identity_verified,
                    "repo": repo,
                    "provider": effective_route.target_provider,
                    "backend": backend,
                    "region": pinned_region,
                    "compat_fixes": compat_fixes,
                    "original_model": effective_route.original_model,
                    "target_model": effective_route.target_model,
                    "route_reason": effective_route.reason,
                    "prompt_tokens": um.prompt_tokens,
                    "cached_tokens": um.cached_tokens,
                    "cache_creation_tokens": um.cache_creation_tokens,
                    "cache_creation_5m_tokens": um.cache_creation_5m_tokens,
                    "cache_creation_1h_tokens": um.cache_creation_1h_tokens,
                    "cache_creation_unknown_tokens": um.cache_creation_unknown_tokens,
                    "completion_tokens": um.completion_tokens,
                    "is_stream": False,
                    "usage_observed": um.usage_observed,
                    "raw_cost_usd": raw_usd,
                    "actual_cost_usd": actual_usd,
                    "saved_usd": saved_usd,
                    "ttft_ms": total_ms,
                    "total_ms": total_ms,
                    "proxy_overhead_ms": overhead_ms,
                    "budget_session": budget_session,
                    "sentinel_receipt": resp_headers.get("X-CacheSurgeon-Sentinel-Receipt", ""),
                    "raw_prefix_hash": heal_report.raw_prefix_hash,
                    "healed_prefix_hash": heal_report.healed_prefix_hash,
                    "fixes_applied": heal_report.fixes_applied,
                    "cache_miss_prevented": heal_report.cache_miss_prevented,
                    "secrets_redacted": secret_report.count,
                    "tools_blocked": fw_report.blocked_count,
                    "tool_result_tokens_saved": tr_tokens_saved,
                    "schema_tokens_saved": schema_tokens_saved,
                    "breaker_action": verdict.action,
                    "raw_preview": heal_report.raw_preview,
                    "healed_preview": heal_report.healed_preview,
                }
            )
            FlightRecorder(self.ledger).record_turn(
                session_id=session_id,
                request_id=req_id,
                model=effective_route.target_model,
                prefix_hash=heal_report.healed_prefix_hash,
                policy=eff_policy,
                actual_cost_usd=actual_usd,
                saved_usd=saved_usd,
                secrets_redacted=secret_report.count,
                tools_blocked=fw_report.blocked_count,
                breaker_action=verdict.action,
                failover_reason=resp_headers.get("X-CacheSurgeon-Failover", ""),
            )
            self._emit_request_telemetry(
                session_id=session_id,
                seat_id=seat_id,
                team=team,
                role=principal_role,
                repo=repo,
                model=effective_route.target_model,
                backend=backend,
                region=pinned_region,
                um=um,
                raw_usd=raw_usd,
                actual_usd=actual_usd,
                saved_usd=saved_usd,
                tool_result_tokens_saved=tr_tokens_saved,
                schema_tokens_saved=schema_tokens_saved,
                policy=eff_policy,
                compat_fixes=compat_fixes,
                breaker_action=verdict.action,
            )
            for k, v in _passthrough_response_headers(upstream_resp.headers).items():
                resp_headers.setdefault(k, v)
            self.broadcast({"type": "update", "snapshot": self.snapshot()})
            if not has_explicit_session:
                self.vault.clear_session(session_id)
                self.provenance_guard.clear_session(session_id)
            return Response(
                content=raw_text.encode("utf-8"),
                status_code=upstream_resp.status_code,
                media_type=upstream_resp.headers.get("content-type") or "application/json",
                headers=resp_headers,
            )
        finally:
            if not release_delegated:
                self.breaker.release_inflight_cache_write(budget_session, cw_reservation_id)

    async def _stream_upstream(
        self,
        *,
        request: Request,
        upstream_url: str,
        headers: dict[str, str],
        outbound: dict[str, Any],
        body: bytes,
        resp_headers: dict[str, str],
        session_id: str,
        incoming_provider: str,
        api_style: str,
        route: Any,
        heal_report: Any,
        secret_report_count: int,
        verdict_action: str,
        overhead_ms: float,
        t0: float,
        budget_session: str,
        reservation_id: str = "",
        responses_telemetry: dict[str, Any] | None = None,
        observer: AnthropicEventObserver | None = None,
        auth_scope: str = "",
        prefix_iso_hash: str = "",
        requested_ttl: str = "5m",
        has_explicit_session: bool = False,
        projection_supported: bool = False,
        seat_id: str = "default",
        repo: str = "",
        principal_key: str = "",
        tool_annotations: dict[str, dict[str, Any]] | None = None,
        approval_handler: Any = None,
        tool_result_tokens_saved: int = 0,
        schema_tokens_saved: int = 0,
        team: str = "default",
        principal_role: str = "",
        identity_verified: bool = False,
        backend: str = "",
        region: str = "",
        compat_fixes: list[str] | None = None,
        eff_policy: GuardrailPolicy | None = None,
        usage_provider: str = "",
        cloud_model_name: str = "",
        cloud_inbound_headers: dict[str, str] | None = None,
    ) -> Response:
        assert self._client is not None
        active_policy = eff_policy or self.policy
        eff_backend = backend or route.target_provider
        is_cloud_adapter = eff_backend in ("bedrock", "vertex", "gemini")
        eff_usage_provider = usage_provider or incoming_provider
        eff_compat_fixes = list(compat_fixes) if compat_fixes else []

        req = self._client.build_request("POST", upstream_url, content=body, headers=headers)
        try:
            resp = await self._client.send(req, stream=True)
        except httpx.TimeoutException as exc:
            raise HTTPException(status_code=504, detail="Upstream provider request timed out.") from exc
        except httpx.HTTPError as exc:
            raise HTTPException(status_code=502, detail=f"Upstream provider error: {exc}") from exc
        effective_route = route

        def _finalize_stream_error(
            *,
            status_code: int,
            err_bytes: bytes,
            media_type: str,
            passthrough_headers: dict[str, str],
            err_route: Any,
        ) -> Response:
            for k, v in passthrough_headers.items():
                resp_headers.setdefault(k, v)
            total_ms = round((time.perf_counter() - t0) * 1000)
            req_id = self.ledger.record_request(
                {
                    "session_id": session_id,
                    "seat_id": seat_id,
                    "repo": repo,
                    "provider": err_route.target_provider,
                    "original_model": err_route.original_model,
                    "target_model": err_route.target_model,
                    "route_reason": f"upstream_http_{status_code}",
                    "is_stream": True,
                    "usage_observed": False,
                    "ttft_ms": total_ms,
                    "total_ms": total_ms,
                    "proxy_overhead_ms": overhead_ms,
                    "budget_session": budget_session,
                    "sentinel_receipt": resp_headers.get("X-CacheSurgeon-Sentinel-Receipt", ""),
                    "raw_prefix_hash": heal_report.raw_prefix_hash,
                    "healed_prefix_hash": heal_report.healed_prefix_hash,
                    "fixes_applied": heal_report.fixes_applied,
                    "cache_miss_prevented": False,
                    "secrets_redacted": secret_report_count,
                    "breaker_action": verdict_action,
                    "raw_preview": heal_report.raw_preview,
                    "healed_preview": heal_report.healed_preview,
                }
            )
            FlightRecorder(self.ledger).record_turn(
                session_id=session_id,
                request_id=req_id,
                model=err_route.target_model,
                prefix_hash=heal_report.healed_prefix_hash,
                policy=self.policy,
                actual_cost_usd=0.0,
                saved_usd=0.0,
                secrets_redacted=secret_report_count,
                tools_blocked=0,
                breaker_action=verdict_action,
                failover_reason=resp_headers.get("X-CacheSurgeon-Failover", ""),
            )
            self.broadcast({"type": "update", "snapshot": self.snapshot()})
            if not has_explicit_session:
                self.vault.clear_session(session_id)
                self.provenance_guard.clear_session(session_id)
            return Response(
                content=err_bytes,
                status_code=status_code,
                media_type=media_type,
                headers=resp_headers,
            )

        if (
            eff_backend in ("bedrock", "vertex")
            and resp.status_code in (429, 503, 529)
            and cloud_model_name
        ):
            region_pool = (
                self.settings.bedrock_regions
                if eff_backend == "bedrock"
                else self.settings.vertex_regions
            )
            alt_region = self.region_router.failover_region(session_id, eff_backend, region_pool)
            if alt_region and alt_region != region:
                await resp.aclose()
                if eff_backend == "bedrock":
                    alt_url, alt_hdrs, alt_body, _ = build_bedrock_request(
                        model=cloud_model_name,
                        payload=outbound,
                        region=alt_region,
                        endpoint=self.settings.bedrock_endpoint,
                        bearer_token=self.settings.bedrock_bearer_token,
                        access_key=self.settings.aws_access_key_id,
                        secret_key=self.settings.aws_secret_access_key,
                        session_token=self.settings.aws_session_token,
                        inbound_headers=cloud_inbound_headers,
                        stream=True,
                    )
                    alt_bytes = json.dumps(alt_body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                else:
                    alt_url, alt_hdrs, alt_body, _ = build_vertex_request(
                        model=cloud_model_name,
                        payload=outbound,
                        project=self.settings.vertex_project,
                        region=alt_region,
                        endpoint=self.settings.vertex_endpoint,
                        access_token=self.settings.vertex_access_token,
                        inbound_headers=cloud_inbound_headers,
                        stream=True,
                    )
                    alt_bytes = json.dumps(alt_body, sort_keys=True, ensure_ascii=False).encode("utf-8")
                alt_req = self._client.build_request("POST", alt_url, content=alt_bytes, headers=alt_hdrs)
                resp = await self._client.send(alt_req, stream=True)
                region = alt_region
                resp_headers["X-CacheSurgeon-Region"] = alt_region

        if (
            resp.status_code in (400, 403)
            and not is_cloud_adapter
            and active_policy.failover_on_refusal
            and route.target_provider != "ollama"
        ):
            try:
                orig_err_bytes = await resp.aread()
            finally:
                await resp.aclose()
            orig_status = resp.status_code
            orig_media = resp.headers.get("content-type") or "application/json"
            orig_passthrough = _passthrough_response_headers(resp.headers)
            is_refusal, refusal_reason = is_upstream_safeguard_refusal(orig_status, orig_err_bytes)
            recovered_resp: httpx.Response | None = None
            if is_refusal:
                recovered_resp, fb_route, fb_headers = await self._attempt_refusal_failover(
                    request=request,
                    route=route,
                    outbound=outbound,
                    upstream_url=upstream_url,
                    incoming_provider=incoming_provider,
                    api_style=api_style,
                    session_id=session_id,
                    seat_id=seat_id,
                    repo=repo,
                    refusal_reason=refusal_reason,
                    streaming=True,
                    sticky_ttl_seconds=active_policy.refusal_sticky_ttl_seconds,
                )
                if recovered_resp is not None:
                    effective_route = fb_route
                    resp_headers.update(fb_headers)
            if recovered_resp is None:
                if observer is not None:
                    observer.observe_http_error(resp)
                return _finalize_stream_error(
                    status_code=orig_status,
                    err_bytes=orig_err_bytes,
                    media_type=orig_media,
                    passthrough_headers=orig_passthrough,
                    err_route=route,
                )
            resp = recovered_resp

        if resp.status_code == 429 and not is_cloud_adapter and route.target_provider != "ollama":
            try:
                orig_err_bytes = await resp.aread()
            finally:
                await resp.aclose()
            orig_status = resp.status_code
            orig_media = resp.headers.get("content-type") or "application/json"
            orig_passthrough = _passthrough_response_headers(resp.headers)
            recovered_resp, fb_route, fb_headers = await self._attempt_cascade_failover(
                request=request,
                route=route,
                outbound=outbound,
                upstream_url=upstream_url,
                incoming_provider=incoming_provider,
                api_style=api_style,
                session_id=session_id,
                seat_id=seat_id,
                repo=repo,
                reason_kind="429",
                streaming=True,
            )
            if recovered_resp is None:
                if observer is not None:
                    observer.observe_http_error(resp)
                return _finalize_stream_error(
                    status_code=orig_status,
                    err_bytes=orig_err_bytes,
                    media_type=orig_media,
                    passthrough_headers=orig_passthrough,
                    err_route=route,
                )
            effective_route = fb_route
            resp_headers.update(fb_headers)
            resp = recovered_resp

        if (
            resp.status_code in (500, 502, 503, 529)
            and not is_cloud_adapter
            and route.target_provider != "ollama"
            and active_policy.failover_on_overload
            and active_policy.cascade_mode != "off"
        ):
            try:
                orig_err_bytes = await resp.aread()
            finally:
                await resp.aclose()
            orig_status = resp.status_code
            orig_media = resp.headers.get("content-type") or "application/json"
            orig_passthrough = _passthrough_response_headers(resp.headers)
            is_ov, ov_reason = is_upstream_overload(
                orig_status, orig_err_bytes, provider=route.target_provider
            )
            recovered_resp = None
            if is_ov:
                recovered_resp, fb_route, fb_headers = await self._attempt_cascade_failover(
                    request=request,
                    route=route,
                    outbound=outbound,
                    upstream_url=upstream_url,
                    incoming_provider=incoming_provider,
                    api_style=api_style,
                    session_id=session_id,
                    seat_id=seat_id,
                    repo=repo,
                    reason_kind="overload",
                    trigger_detail=ov_reason,
                    streaming=True,
                )
                if recovered_resp is not None:
                    effective_route = fb_route
                    resp_headers.update(fb_headers)
            if recovered_resp is None:
                if observer is not None:
                    observer.observe_http_error(resp)
                return _finalize_stream_error(
                    status_code=orig_status,
                    err_bytes=orig_err_bytes,
                    media_type=orig_media,
                    passthrough_headers=orig_passthrough,
                    err_route=route,
                )
            resp = recovered_resp

        for k, v in _passthrough_response_headers(resp.headers).items():
            resp_headers.setdefault(k, v)

        if resp.status_code >= 400:
            try:
                err_bytes = await resp.aread()
                if observer is not None:
                    observer.observe_http_error(resp)
            finally:
                await resp.aclose()
            return _finalize_stream_error(
                status_code=resp.status_code,
                err_bytes=err_bytes,
                media_type=resp.headers.get("content-type") or "application/json",
                passthrough_headers={},
                err_route=effective_route,
            )

        is_bedrock_eventstream = (
            eff_backend == "bedrock"
            and "amazon.eventstream" in (resp.headers.get("content-type") or "").lower()
        )
        bedrock_decoder = BedrockEventStreamDecoder() if is_bedrock_eventstream else None

        def _decode_stream_chunk(raw_chunk: bytes) -> bytes:
            if bedrock_decoder is None:
                return raw_chunk
            try:
                return b"".join(bedrock_decoder.feed(raw_chunk))
            except Exception as exc:
                err_obj = json.dumps(
                    {"type": "error", "error": {"type": "bedrock_stream_decode_error", "message": str(exc)}}
                )
                return f"event: error\ndata: {err_obj}\n\n".encode("utf-8")

        prefetched: list[bytes] = []
        resp_iter: AsyncIterator[bytes] | None = None
        peek_exhausted = False
        peek_first_t: float | None = None
        stage1_failover = False

        # Stage 1: Non-blocking single-chunk peek (never waits for chunk 2)
        if (
            active_policy.failover_on_refusal
            and not is_cloud_adapter
            and effective_route.target_provider != "ollama"
            and resp.status_code == 200
        ):
            peek_refusal_reason = ""
            peek_refusal_parsed: dict[str, Any] | None = None
            peek_msg_start_parsed: dict[str, Any] | None = None
            resp_iter = resp.aiter_bytes()
            try:
                first_chunk = b""
                async for chunk in resp_iter:
                    if chunk:
                        first_chunk = chunk
                        peek_first_t = time.perf_counter()
                        break
                else:
                    peek_exhausted = True

                if first_chunk:
                    prefetched.append(first_chunk)
                    peek_buf = first_chunk.decode("utf-8", errors="ignore")
                    saw_visible = False
                    scan_lines = peek_buf.split("\n")
                    complete_lines = scan_lines[:-1]
                    if peek_exhausted and scan_lines[-1]:
                        complete_lines.append(scan_lines[-1])
                    for raw_line in complete_lines:
                        line = raw_line.rstrip("\r")
                        if line.startswith("data:") and line != "data: [DONE]":
                            try:
                                parsed = json.loads(line[5:].lstrip())
                            except json.JSONDecodeError:
                                continue
                            if isinstance(parsed, dict):
                                if incoming_provider == "anthropic" and parsed.get("type") == "message_start":
                                    peek_msg_start_parsed = parsed
                                if _is_visible_stream_content_event(
                                    parsed, incoming_provider, api_style
                                ):
                                    saw_visible = True
                                    break
                                is_ref, ref_reason = is_sse_safeguard_event(
                                    parsed, incoming_provider, api_style=api_style
                                )
                                if is_ref:
                                    peek_refusal_reason = ref_reason
                                    peek_refusal_parsed = parsed
                                    break

                    if peek_refusal_reason and not saw_visible:
                        fb_resp, fb_route, fb_headers = await self._attempt_refusal_failover(
                            request=request,
                            route=effective_route,
                            outbound=outbound,
                            upstream_url=upstream_url,
                            incoming_provider=incoming_provider,
                            api_style=api_style,
                            session_id=session_id,
                            seat_id=seat_id,
                            repo=repo,
                            refusal_reason=peek_refusal_reason,
                            streaming=True,
                            sticky_ttl_seconds=active_policy.refusal_sticky_ttl_seconds,
                        )
                        if fb_resp is not None:
                            if observer is not None and peek_refusal_parsed is not None:
                                if peek_msg_start_parsed is not None:
                                    observer.observe(resp, peek_msg_start_parsed)
                                observer.observe(resp, peek_refusal_parsed)
                            stale_lower = {
                                k.lower() for k in _passthrough_response_headers(resp.headers)
                            }
                            for hk in [k for k in resp_headers if k.lower() in stale_lower]:
                                resp_headers.pop(hk, None)
                            await resp.aclose()
                            resp = fb_resp
                            effective_route = fb_route
                            resp_headers.update(fb_headers)
                            for k, v in _passthrough_response_headers(resp.headers).items():
                                resp_headers[k] = v
                            prefetched = []
                            resp_iter = None
                            peek_exhausted = False
                            peek_first_t = None
                            stage1_failover = True
            except Exception:
                await resp.aclose()
                raise

        async def _gen() -> AsyncIterator[bytes]:
            nonlocal resp, effective_route
            first_t: float | None = peek_first_t
            visible_content_emitted = False
            did_stream_failover = stage1_failover
            sent_anthropic_message_start = False
            sent_responses_created = False
            pending_pre_delta_event_line: str | None = None
            last_usage_obj: dict[str, Any] = {}
            anthropic_usage = _AnthropicStreamUsageAccumulator()
            stream_mismatch_recorded = False
            buf = ""
            response_id: str | None = None
            should_rehydrate = self.policy.secret_vault_mode == "reversible" and (
                secret_report_count > 0 or self.vault.has_session_tokens(session_id)
            )
            rehydrator = (
                StreamRehydrator(self.vault, session_id, json_escape=True)
                if should_rehydrate
                else None
            )
            rehydrate_fn = (
                (lambda s: self.vault.rehydrate_text(s, session_id=session_id))
                if should_rehydrate
                else None
            )
            prov_alerts_stream: list[Any] = []
            observed_tool_calls_stream: list[str] = []

            def _stream_extra_inspector(tool_name: str, args_str: str) -> tuple[str, str] | None:
                if tool_name:
                    observed_tool_calls_stream.append(tool_name)
                if not self.policy.sentinel_enabled or self.policy.provenance_guard_mode == "off":
                    return None
                alert = self.provenance_guard.inspect_tool_call(session_id, tool_name, args_str)
                if alert is not None:
                    prov_alerts_stream.append(alert)
                    if self.policy.provenance_guard_mode == "block":
                        return alert.rule, alert.severity
                return None

            stream_guard = StreamToolCallGuard(
                firewall=ToolCallFirewall(
                    self.ledger.quarantined_tool_names(session_id),
                    policy_pack=self.policy_pack,
                    read_only_mode=active_policy.read_only_mode,
                    tool_annotations=tool_annotations,
                ),
                provider=eff_usage_provider,
                mode=active_policy.tool_firewall_mode,
                extra_inspector=_stream_extra_inspector if active_policy.sentinel_enabled else None,
                extra_inspector_mode=active_policy.provenance_guard_mode if active_policy.sentinel_enabled else "off",
                api_style=api_style,
                rehydrate_fn=rehydrate_fn,
                approval_handler=approval_handler,
            )

            def _emit_out(lines: list[str]) -> bytes:
                if not lines:
                    return b""
                joined = "".join(lines)
                if rehydrator is not None:
                    joined = rehydrator.feed(joined)
                return joined.encode("utf-8") if joined else b""

            def _record_stream_usage(parsed: dict[str, Any]) -> None:
                nonlocal last_usage_obj, response_id, stream_mismatch_recorded
                if observer is not None:
                    observer.observe(resp, parsed)
                if not stream_mismatch_recorded and not is_cloud_adapter and effective_route.target_provider != "ollama":
                    candidate_model = ""
                    if isinstance(parsed.get("model"), str):
                        candidate_model = parsed["model"].strip()
                    elif isinstance(parsed.get("message"), dict) and isinstance(parsed["message"].get("model"), str):
                        candidate_model = parsed["message"]["model"].strip()
                    elif isinstance(parsed.get("response"), dict) and isinstance(parsed["response"].get("model"), str):
                        candidate_model = parsed["response"]["model"].strip()
                    if candidate_model:
                        is_mismatch, req_key, served_key = _detect_silent_model_mismatch(
                            effective_route.target_model, candidate_model
                        )
                        if is_mismatch:
                            stream_mismatch_recorded = True
                            self._record_silent_model_downgrade(
                                session_id=session_id,
                                seat_id=seat_id,
                                repo=repo,
                                team=team,
                                role=principal_role,
                                requested_model=effective_route.target_model,
                                served_model=candidate_model,
                                req_key=req_key,
                                served_key=served_key,
                                streaming=True,
                            )
                if eff_usage_provider == "anthropic":
                    anthropic_usage.feed(parsed)
                elif isinstance(parsed.get("usageMetadata"), dict):
                    last_usage_obj = parsed
                elif api_style == "responses":
                    ev_t = parsed.get("type")
                    resp_obj = parsed.get("response")
                    if (
                        ev_t in ("response.completed", "response.incomplete", "response.failed")
                        and isinstance(resp_obj, dict)
                    ):
                        if isinstance(resp_obj.get("id"), str):
                            response_id = resp_obj["id"]
                        if isinstance(resp_obj.get("usage"), dict):
                            last_usage_obj = resp_obj
                    elif parsed.get("usage"):
                        last_usage_obj = parsed
                elif parsed.get("usage"):
                    last_usage_obj = parsed

            stream_recorded = False

            async def _record_stream() -> None:
                nonlocal stream_recorded
                if stream_recorded:
                    return
                stream_recorded = True
                if self.policy.sentinel_enabled:
                    if observed_tool_calls_stream:
                        self.schema_tax.observe_tool_calls(observed_tool_calls_stream, session_id=session_id)
                    prov_verb = "Blocked" if self.policy.provenance_guard_mode == "block" else "Audited"
                    for alert in prov_alerts_stream:
                        self.ledger.record_sentinel_finding(
                            {
                                "session_id": session_id,
                                "seat_id": seat_id,
                                "repo": repo,
                                "kind": "provenance_exfil_blocked",
                                "severity": alert.severity,
                                "tool_name": alert.tool_name,
                                "summary": (
                                    f"{prov_verb} {alert.transform_type} secret exfiltration via "
                                    f"'{alert.tool_name}' mid-SSE stream (rule={alert.rule})."
                                ),
                                "evidence": alert.to_dict(),
                            }
                        )
                self._record_tool_firewall_incidents(
                    stream_guard.report,
                    session_id=session_id,
                    seat_id=seat_id,
                    repo=repo,
                    team=team,
                    role=principal_role,
                    policy=active_policy,
                    is_stream=True,
                )

                total_ms = round((time.perf_counter() - t0) * 1000)
                ttft_ms = round(((first_t or time.perf_counter()) - t0) * 1000)
                um = (
                    anthropic_usage.to_metrics()
                    if eff_usage_provider == "anthropic"
                    else _extract_usage_metrics(last_usage_obj, eff_usage_provider, api_style=api_style)
                )
                now_ts = self._clock()
                ttl_s = 3600 if requested_ttl == "1h" else (300 if incoming_provider == "anthropic" else 600)
                if self.policy.ttl_warmer_enabled:
                    if um.usage_observed and um.prompt_tokens > 0:
                        self.ttl_warmer.observe(
                            session_id=session_id,
                            provider=effective_route.target_provider,
                            model=effective_route.target_model,
                            prefix_tokens=um.prompt_tokens,
                            ttl_seconds=ttl_s,
                            now_ts=now_ts,
                        )
                    prefix_key = (
                        f"{session_id}|{effective_route.target_provider}|{effective_route.target_model}|"
                        f"{effective_route.reason}|{auth_scope}|{prefix_iso_hash}"
                    )
                    projection_eligible = (
                        has_explicit_session
                        and projection_supported
                        and requested_ttl in ("5m", "1h")
                        and um.cache_creation_unknown_tokens == 0
                        and not (um.cache_creation_5m_tokens > 0 and um.cache_creation_1h_tokens > 0)
                    )
                    self.ttl_analyzer.observe(
                        provider=effective_route.target_provider,
                        model=effective_route.target_model,
                        prefix_key=prefix_key,
                        input_tokens=um.input_tokens,
                        cache_read_tokens=um.cached_tokens,
                        cache_creation_5m_tokens=um.cache_creation_5m_tokens,
                        cache_creation_1h_tokens=um.cache_creation_1h_tokens,
                        cache_creation_unknown_tokens=um.cache_creation_unknown_tokens,
                        usage_observed=um.usage_observed,
                        projection_eligible=projection_eligible,
                        now_ts=now_ts,
                    )

                assumed_unhealed = 0 if heal_report.cache_miss_prevented else um.cached_tokens
                raw_usd, actual_usd, saved_usd = estimate_costs(
                    model=effective_route.target_model,
                    prompt_tokens=um.prompt_tokens,
                    cached_tokens=um.cached_tokens,
                    completion_tokens=um.completion_tokens,
                    assumed_unhealed_cached_tokens=assumed_unhealed,
                    original_model=effective_route.original_model,
                    cache_creation_5m_tokens=um.cache_creation_5m_tokens,
                    cache_creation_1h_tokens=um.cache_creation_1h_tokens,
                )
                self.breaker.record_spend(budget_session, actual_usd, principal_id=principal_key)
                if um.usage_observed and (um.prompt_tokens + um.completion_tokens) > 0:
                    self.breaker.record_tokens(budget_session, um.prompt_tokens + um.completion_tokens)
                if um.cache_creation_tokens > 0:
                    self.breaker.record_cache_write(
                        budget_session,
                        um.cache_creation_tokens,
                        window_seconds=self.policy.cache_write_window_seconds,
                    )
                req_id = self.ledger.record_request(
                    {
                        "session_id": session_id,
                        "seat_id": seat_id,
                        "team": team,
                        "principal_role": principal_role,
                        "identity_verified": identity_verified,
                        "repo": repo,
                        "provider": effective_route.target_provider,
                        "backend": eff_backend,
                        "region": region,
                        "compat_fixes": eff_compat_fixes,
                        "original_model": effective_route.original_model,
                        "target_model": effective_route.target_model,
                        "route_reason": effective_route.reason,
                        "prompt_tokens": um.prompt_tokens,
                        "cached_tokens": um.cached_tokens,
                        "cache_creation_tokens": um.cache_creation_tokens,
                        "cache_creation_5m_tokens": um.cache_creation_5m_tokens,
                        "cache_creation_1h_tokens": um.cache_creation_1h_tokens,
                        "cache_creation_unknown_tokens": um.cache_creation_unknown_tokens,
                        "completion_tokens": um.completion_tokens,
                        "is_stream": True,
                        "responses_telemetry": (
                            {**responses_telemetry, "response_id": response_id}
                            if responses_telemetry is not None
                            else None
                        ),
                        "usage_observed": um.usage_observed,
                        "raw_cost_usd": raw_usd,
                        "actual_cost_usd": actual_usd,
                        "saved_usd": saved_usd,
                        "ttft_ms": ttft_ms,
                        "total_ms": total_ms,
                        "proxy_overhead_ms": overhead_ms,
                        "budget_session": budget_session,
                        "sentinel_receipt": resp_headers.get("X-CacheSurgeon-Sentinel-Receipt", ""),
                        "raw_prefix_hash": heal_report.raw_prefix_hash,
                        "healed_prefix_hash": heal_report.healed_prefix_hash,
                        "fixes_applied": heal_report.fixes_applied,
                        "cache_miss_prevented": heal_report.cache_miss_prevented,
                        "secrets_redacted": secret_report_count,
                        "tools_blocked": stream_guard.report.blocked_count,
                        "tool_result_tokens_saved": tool_result_tokens_saved,
                        "schema_tokens_saved": schema_tokens_saved,
                        "breaker_action": verdict_action,
                        "raw_preview": heal_report.raw_preview,
                        "healed_preview": heal_report.healed_preview,
                    }
                )
                FlightRecorder(self.ledger).record_turn(
                    session_id=session_id,
                    request_id=req_id,
                    model=effective_route.target_model,
                    prefix_hash=heal_report.healed_prefix_hash,
                    policy=active_policy,
                    actual_cost_usd=actual_usd,
                    saved_usd=saved_usd,
                    secrets_redacted=secret_report_count,
                    tools_blocked=stream_guard.report.blocked_count,
                    breaker_action=verdict_action,
                    failover_reason=resp_headers.get("X-CacheSurgeon-Failover", ""),
                )
                self._emit_request_telemetry(
                    session_id=session_id,
                    seat_id=seat_id,
                    team=team,
                    role=principal_role,
                    repo=repo,
                    model=effective_route.target_model,
                    backend=eff_backend,
                    region=region,
                    um=um,
                    raw_usd=raw_usd,
                    actual_usd=actual_usd,
                    saved_usd=saved_usd,
                    tool_result_tokens_saved=tool_result_tokens_saved,
                    schema_tokens_saved=schema_tokens_saved,
                    policy=active_policy,
                    compat_fixes=eff_compat_fixes,
                    breaker_action=verdict_action,
                )
                self.broadcast({"type": "update", "snapshot": self.snapshot()})

            async def _drain_fallback_stream() -> AsyncIterator[bytes]:
                fb_buf = ""
                skip_data_and_blank = False
                skip_blank = False
                skip_events: set[str] = set()
                if incoming_provider == "anthropic" and sent_anthropic_message_start:
                    skip_events.add("message_start")
                elif api_style == "responses" and sent_responses_created:
                    skip_events.update(("response.created", "response.in_progress"))

                async def _handle_fb_line(fb_line_with_nl: str) -> list[str]:
                    nonlocal skip_data_and_blank, skip_blank
                    fb_line = fb_line_with_nl.rstrip("\r\n")
                    fb_stripped = fb_line.strip()
                    if skip_data_and_blank:
                        if fb_stripped.startswith("data:"):
                            if fb_stripped != "data: [DONE]":
                                try:
                                    fb_parsed = json.loads(fb_stripped[5:].lstrip())
                                    if isinstance(fb_parsed, dict):
                                        _record_stream_usage(fb_parsed)
                                except json.JSONDecodeError:
                                    pass
                            skip_data_and_blank = False
                            skip_blank = True
                            return []
                        skip_data_and_blank = False
                        if not fb_stripped:
                            return []
                    if skip_blank:
                        skip_blank = False
                        if not fb_stripped:
                            return []
                    if skip_events and fb_stripped.startswith("event:"):
                        ev_name = fb_stripped[6:].strip()
                        if ev_name in skip_events:
                            skip_data_and_blank = True
                            return []
                    if fb_stripped.startswith("data:") and fb_stripped != "data: [DONE]":
                        try:
                            fb_parsed = json.loads(fb_stripped[5:].lstrip())
                        except json.JSONDecodeError:
                            fb_parsed = None
                        if isinstance(fb_parsed, dict):
                            _record_stream_usage(fb_parsed)
                            if fb_parsed.get("type") in skip_events:
                                skip_blank = True
                                return []
                    return await stream_guard.afeed_line(fb_line_with_nl)

                async for fb_chunk in resp.aiter_bytes():
                    fb_buf += fb_chunk.decode("utf-8", errors="ignore")
                    fb_emitted: list[str] = []
                    while "\n" in fb_buf:
                        fb_raw_line, fb_buf = fb_buf.split("\n", 1)
                        fb_emitted.extend(await _handle_fb_line(fb_raw_line + "\n"))
                    fb_out = _emit_out(fb_emitted)
                    if fb_out:
                        yield fb_out

                fb_tail_emitted: list[str] = []
                if fb_buf:
                    fb_tail_emitted.extend(await _handle_fb_line(fb_buf))
                fb_tail_emitted.extend(await stream_guard.aflush())
                fb_out_tail = _emit_out(fb_tail_emitted)
                if fb_out_tail:
                    yield fb_out_tail

            async def _splice_failover(ref_reason: str) -> bool:
                nonlocal resp, effective_route, did_stream_failover
                nonlocal pending_pre_delta_event_line, anthropic_usage, last_usage_obj, buf
                fb_resp, fb_route, fb_headers = await self._attempt_refusal_failover(
                    request=request,
                    route=effective_route,
                    outbound=outbound,
                    upstream_url=upstream_url,
                    incoming_provider=incoming_provider,
                    api_style=api_style,
                    session_id=session_id,
                    seat_id=seat_id,
                    repo=repo,
                    refusal_reason=ref_reason,
                    streaming=True,
                    sticky_ttl_seconds=active_policy.refusal_sticky_ttl_seconds,
                )
                if fb_resp is None:
                    return False
                if observer is not None:
                    observer.message_id = None
                await resp.aclose()
                resp = fb_resp
                effective_route = fb_route
                resp_headers.update(fb_headers)
                did_stream_failover = True
                pending_pre_delta_event_line = None
                anthropic_usage = _AnthropicStreamUsageAccumulator()
                last_usage_obj = {}
                buf = ""
                return True

            async def _iter_chunks() -> AsyncIterator[bytes]:
                for ch in prefetched:
                    decoded = _decode_stream_chunk(ch)
                    if decoded:
                        yield decoded
                if resp_iter is not None:
                    if not peek_exhausted:
                        async for ch in resp_iter:
                            decoded = _decode_stream_chunk(ch)
                            if decoded:
                                yield decoded
                else:
                    async for ch in resp.aiter_bytes():
                        decoded = _decode_stream_chunk(ch)
                        if decoded:
                            yield decoded
                if bedrock_decoder is not None and bedrock_decoder.has_pending:
                    logger.warning(
                        "Bedrock EventStream ended with incomplete trailing buffered frame bytes."
                    )

            spliced = False
            try:
                async for chunk in _iter_chunks():
                    if first_t is None and chunk:
                        first_t = time.perf_counter()
                    text = chunk.decode("utf-8", errors="ignore")
                    buf += text
                    emitted_lines: list[str] = []
                    while "\n" in buf:
                        raw_line, buf = buf.split("\n", 1)
                        line_with_nl = raw_line + "\n"
                        line = raw_line.rstrip("\r")
                        stripped = line.strip()
                        guard_active = (
                            active_policy.failover_on_refusal
                            and not is_cloud_adapter
                            and not visible_content_emitted
                            and not did_stream_failover
                            and effective_route.target_provider != "ollama"
                        )
                        if guard_active and stripped.startswith("event:"):
                            ev_name = stripped[6:].strip()
                            if ev_name in _PRE_DELTA_HOLD_EVENTS:
                                if pending_pre_delta_event_line is not None:
                                    emitted_lines.extend(
                                        await stream_guard.afeed_line(pending_pre_delta_event_line)
                                    )
                                pending_pre_delta_event_line = line_with_nl
                                continue

                        parsed: dict[str, Any] | None = None
                        if stripped.startswith("data:") and stripped != "data: [DONE]":
                            try:
                                maybe_dict = json.loads(stripped[5:].lstrip())
                                if isinstance(maybe_dict, dict):
                                    parsed = maybe_dict
                            except json.JSONDecodeError:
                                pass

                        if guard_active and parsed is not None:
                            is_ref, ref_reason = is_sse_safeguard_event(
                                parsed, incoming_provider, api_style=api_style
                            )
                            if is_ref:
                                if await _splice_failover(ref_reason):
                                    out_before = _emit_out(emitted_lines)
                                    if out_before:
                                        yield out_before
                                    async for fb_bytes in _drain_fallback_stream():
                                        yield fb_bytes
                                    spliced = True
                                    break

                        if pending_pre_delta_event_line is not None:
                            emitted_lines.extend(
                                await stream_guard.afeed_line(pending_pre_delta_event_line)
                            )
                            pending_pre_delta_event_line = None

                        if parsed is not None:
                            if not visible_content_emitted and _is_visible_stream_content_event(
                                parsed, incoming_provider, api_style
                            ):
                                visible_content_emitted = True
                            if (
                                incoming_provider == "anthropic"
                                and parsed.get("type") == "message_start"
                            ):
                                sent_anthropic_message_start = True
                            elif (
                                api_style == "responses"
                                and parsed.get("type") in ("response.created", "response.in_progress")
                            ):
                                sent_responses_created = True
                            _record_stream_usage(parsed)
                        emitted_lines.extend(await stream_guard.afeed_line(line_with_nl))
                    if spliced:
                        break
                    out_bytes = _emit_out(emitted_lines)
                    if out_bytes:
                        yield out_bytes

                if not spliced:
                    # Handle trailing SSE line without final newline (if any)
                    tail_emitted: list[str] = []
                    if buf:
                        tail_line = buf.rstrip("\r")
                        tail_stripped = tail_line.strip()
                        parsed_tail: dict[str, Any] | None = None
                        if tail_stripped.startswith("data:") and tail_stripped != "data: [DONE]":
                            try:
                                maybe_dict = json.loads(tail_stripped[5:].lstrip())
                                if isinstance(maybe_dict, dict):
                                    parsed_tail = maybe_dict
                            except json.JSONDecodeError:
                                pass
                        guard_active = (
                            active_policy.failover_on_refusal
                            and not is_cloud_adapter
                            and not visible_content_emitted
                            and not did_stream_failover
                            and effective_route.target_provider != "ollama"
                        )
                        if guard_active and parsed_tail is not None:
                            is_ref, ref_reason = is_sse_safeguard_event(
                                parsed_tail, incoming_provider, api_style=api_style
                            )
                            if is_ref and await _splice_failover(ref_reason):
                                async for fb_bytes in _drain_fallback_stream():
                                    yield fb_bytes
                                spliced = True
                        if not spliced:
                            if pending_pre_delta_event_line is not None:
                                tail_emitted.extend(
                                    await stream_guard.afeed_line(pending_pre_delta_event_line)
                                )
                                pending_pre_delta_event_line = None
                            if parsed_tail is not None:
                                _record_stream_usage(parsed_tail)
                            tail_emitted.extend(await stream_guard.afeed_line(buf))
                    if not spliced:
                        if pending_pre_delta_event_line is not None:
                            tail_emitted.extend(
                                await stream_guard.afeed_line(pending_pre_delta_event_line)
                            )
                            pending_pre_delta_event_line = None
                        tail_emitted.extend(await stream_guard.aflush())
                        out_tail = _emit_out(tail_emitted)
                        if out_tail:
                            yield out_tail

                if rehydrator is not None:
                    tail = rehydrator.flush()
                    if tail:
                        yield tail.encode("utf-8")
            finally:
                # A client disconnect can cancel the generator at its next await.
                telemetry_task = asyncio.create_task(_record_stream())
                self._stream_telemetry_tasks.add(telemetry_task)
                telemetry_task.add_done_callback(self._stream_telemetry_done)
                try:
                    try:
                        await resp.aclose()
                    finally:
                        if not has_explicit_session:
                            self.vault.clear_session(session_id)
                            self.provenance_guard.clear_session(session_id)
                    await asyncio.shield(telemetry_task)
                finally:
                    if reservation_id:
                        self.breaker.release_inflight_cache_write(budget_session, reservation_id)

        return StreamingResponse(
            _gen(),
            status_code=resp.status_code,
            media_type=("text/event-stream" if is_bedrock_eventstream else (resp.headers.get("content-type") or "text/event-stream")),
            headers=resp_headers,
        )

    async def handle_gemini_native(self, request: Request, model_action: str) -> Response:
        """Native Google Gemini pass-through: POST /v1beta/models/{model}:{action}."""
        assert self._client is not None
        if ":" not in model_action:
            raise HTTPException(status_code=400, detail="Expected /v1beta/models/{model}:{action}.")
        model_name, action = model_action.rsplit(":", 1)
        model_name = model_name.strip()
        action = action.strip()
        if not model_name or action not in ("generateContent", "streamGenerateContent"):
            raise HTTPException(
                status_code=400,
                detail=f"Unsupported Gemini action '{action}'. Use generateContent or streamGenerateContent.",
            )
        is_stream = action == "streamGenerateContent"
        try:
            raw_payload = await request.json()
        except Exception as exc:
            raise HTTPException(status_code=400, detail="Malformed JSON request body.") from exc
        if not isinstance(raw_payload, dict):
            raise HTTPException(status_code=400, detail="Request body must be a JSON object.")

        verified_principal: VerifiedPrincipal | None = getattr(
            request.state, "verified_principal", None
        )
        if verified_principal is not None:
            seat_id = verified_principal.seat_id
            team = verified_principal.team
            principal_role = verified_principal.role
            identity_verified = True
        else:
            seat_id = (request.headers.get("x-cachesurgeon-seat") or "default").strip() or "default"
            team = (request.headers.get("x-cachesurgeon-team") or "default").strip() or "default"
            principal_role = ""
            identity_verified = False
        repo = (request.headers.get("x-cachesurgeon-repo") or "").strip()
        eff_policy = self._effective_policy_for_principal(verified_principal)
        session_id, has_explicit_session = self._request_session(request, raw_payload)
        t0 = time.perf_counter()

        cleanup_delegated = False
        try:
            if verified_principal is not None and verified_principal.allowed_models:
                allowed_pats = verified_principal.allowed_models
                if model_name not in allowed_pats and f"gemini:{model_name}" not in allowed_pats:
                    if not any(
                        fnmatch.fnmatchcase(model_name, pat)
                        or fnmatch.fnmatchcase(f"gemini:{model_name}", pat)
                        for pat in allowed_pats
                    ):
                        return JSONResponse(
                            status_code=403,
                            content={
                                "error": {
                                    "type": "model_not_allowed",
                                    "code": "model_not_allowed",
                                    "message": (
                                        f"Model '{model_name}' is not allowed for principal "
                                        f"'{verified_principal.subject}'."
                                    ),
                                }
                            },
                        )

            principal = getattr(request.state, "proxy_principal", "")
            principal_key = f"{principal}:{seat_id}" if principal else seat_id
            anonymous_budget = f"{principal}:default" if principal else "default"
            budget_session = session_id if has_explicit_session else anonymous_budget
            persisted_spend = 0.0
            persisted_tokens = 0
            if principal and verified_principal is None:
                label = budget_session.removeprefix(f"{principal}:")
                pending, persisted_spend = self.ledger.authenticated_budget(label, budget_session)
                if pending:
                    return JSONResponse(
                        status_code=409,
                        content={
                            "error": {
                                "type": "legacy_spend_unassigned",
                                "message": "Ask your gateway administrator to reconcile historical spend for this session.",
                            }
                        },
                    )
                if eff_policy.max_session_tokens > 0:
                    persisted_tokens = self.ledger.session_tokens_for_budget(budget_session)

            persisted_seat_daily_spend = (
                self.ledger.rolling_seat_spend(
                    seat_id,
                    hours=24,
                    principal_prefix=(principal if verified_principal is None else ""),
                )
                if eff_policy.max_seat_daily_usd > 0
                else 0.0
            )

            # Team rolling 24h daily budget ceiling
            if eff_policy.circuit_breaker_enabled and eff_policy.max_team_daily_usd > 0:
                team_daily_spend = self.ledger.rolling_team_spend(team, hours=24)
                if team_daily_spend >= eff_policy.max_team_daily_usd:
                    loop_saved_est = max(0.05, round(eff_policy.max_session_usd * 0.1, 4))
                    reason = (
                        f"Team '{team}' daily spend (${team_daily_spend:.4f}) reached "
                        f"24h cap (${eff_policy.max_team_daily_usd:.2f})."
                    )
                    self.ledger.record_incident(
                        session_id=session_id,
                        kind="breaker_tripped",
                        severity="critical",
                        summary=reason,
                        meta={
                            "action": "trip",
                            "trip_reason": "team_daily_budget",
                            "team": team,
                            "team_daily_spend_usd": team_daily_spend,
                        },
                        seat_id=seat_id,
                        repo=repo,
                        team=team,
                    )
                    self.ledger.record_request(
                        {
                            "session_id": session_id,
                            "seat_id": seat_id,
                            "team": team,
                            "principal_role": principal_role,
                            "identity_verified": identity_verified,
                            "repo": repo,
                            "provider": "gemini",
                            "backend": "gemini",
                            "original_model": model_name,
                            "target_model": model_name,
                            "route_reason": "circuit_breaker_tripped",
                            "breaker_action": "trip",
                            "loop_saved_usd": loop_saved_est,
                        }
                    )
                    self._emit_security_event(
                        "breaker_tripped",
                        severity="critical",
                        session_id=session_id,
                        seat_id=seat_id,
                        team=team,
                        role=principal_role,
                        repo=repo,
                        summary=reason,
                        policy=eff_policy,
                        details={
                            "trip_reason": "team_daily_budget",
                            "team_daily_spend_usd": team_daily_spend,
                        },
                    )
                    self.broadcast({"type": "update", "snapshot": self.snapshot()})
                    return JSONResponse(
                        status_code=429,
                        content={
                            "error": {
                                "type": "cachesurgeon_circuit_breaker",
                                "code": "team_daily_budget",
                                "trip_reason": "team_daily_budget",
                                "message": reason,
                                "session_id": session_id,
                                "seat_id": seat_id,
                                "team": team,
                                "team_daily_spend_usd": team_daily_spend,
                            }
                        },
                        headers={
                            "X-CacheSurgeon-Breaker": "tripped",
                            "X-CacheSurgeon-Breaker-Reason": "team_daily_budget",
                        },
                    )

            scrubbed_payload, secret_report = self.vault.scrub_payload(
                raw_payload,
                session_id=session_id,
                mode=eff_policy.secret_vault_mode,
                redact_pii=eff_policy.redact_pii,
            )
            if secret_report.count > 0:
                sec_summary = (
                    f"Scrubbed {secret_report.count} secret/PII match(es) on native Gemini egress."
                )
                self.ledger.record_incident(
                    session_id=session_id,
                    kind="secret_redacted",
                    severity="high",
                    summary=sec_summary,
                    meta={"categories": secret_report.categories, "count": secret_report.count},
                    seat_id=seat_id,
                    repo=repo,
                    team=team,
                )
                self._emit_security_event(
                    "secret_redacted",
                    severity="high",
                    session_id=session_id,
                    seat_id=seat_id,
                    team=team,
                    role=principal_role,
                    repo=repo,
                    summary=sec_summary,
                    policy=eff_policy,
                    details={"categories": secret_report.categories, "count": secret_report.count},
                )

            checked_payload, verdict = self.breaker.evaluate(
                scrubbed_payload,
                session_id=budget_session,
                loop_session_id=session_id,
                enabled=eff_policy.circuit_breaker_enabled,
                action=eff_policy.breaker_action,
                repeat_threshold=eff_policy.loop_repeat_threshold,
                max_session_usd=eff_policy.max_session_usd,
                persisted_spend=persisted_spend,
                principal_id=principal_key,
                max_requests_per_minute=eff_policy.max_requests_per_minute,
                max_usd_per_minute=eff_policy.max_usd_per_minute,
                max_seat_daily_usd=eff_policy.max_seat_daily_usd,
                persisted_seat_daily_spend=persisted_seat_daily_spend,
                max_session_tokens=eff_policy.max_session_tokens,
                persisted_tokens=persisted_tokens,
            )
            if verdict.triggered and verdict.action == "trip":
                loop_saved_est = max(0.05, round(eff_policy.max_session_usd * 0.1, 4))
                inc_meta = {
                    "action": "trip",
                    "repeats": verdict.repeat_count,
                    "trip_reason": verdict.trip_reason or "circuit_breaker_tripped",
                }
                self.ledger.record_incident(
                    session_id=session_id,
                    kind="breaker_tripped",
                    severity="critical",
                    summary=verdict.reason,
                    meta=inc_meta,
                    seat_id=seat_id,
                    repo=repo,
                    team=team,
                )
                self.ledger.record_request(
                    {
                        "session_id": session_id,
                        "seat_id": seat_id,
                        "team": team,
                        "principal_role": principal_role,
                        "identity_verified": identity_verified,
                        "repo": repo,
                        "provider": "gemini",
                        "backend": "gemini",
                        "original_model": model_name,
                        "target_model": model_name,
                        "route_reason": "circuit_breaker_tripped",
                        "secrets_redacted": secret_report.count,
                        "breaker_action": "trip",
                        "loop_saved_usd": loop_saved_est,
                    }
                )
                self._emit_security_event(
                    "breaker_tripped",
                    severity="critical",
                    session_id=session_id,
                    seat_id=seat_id,
                    team=team,
                    role=principal_role,
                    repo=repo,
                    summary=verdict.reason,
                    policy=eff_policy,
                    details=inc_meta,
                )
                self.broadcast({"type": "update", "snapshot": self.snapshot()})
                trip_headers = {"X-CacheSurgeon-Breaker": "tripped"}
                if verdict.trip_reason:
                    trip_headers["X-CacheSurgeon-Breaker-Reason"] = verdict.trip_reason
                return JSONResponse(
                    status_code=429,
                    content={
                        "error": {
                            "type": "cachesurgeon_circuit_breaker",
                            "code": verdict.trip_reason or "circuit_breaker_tripped",
                            "trip_reason": verdict.trip_reason or "circuit_breaker_tripped",
                            "message": verdict.reason,
                            "session_id": session_id,
                            "seat_id": seat_id,
                            "team": team,
                            "session_spend_usd": verdict.session_spend_usd,
                            "session_tokens": verdict.session_tokens,
                            "seat_daily_spend_usd": verdict.seat_daily_spend_usd,
                            "requests_per_minute": verdict.requests_per_minute,
                            "usd_per_minute": verdict.usd_per_minute,
                        }
                    },
                    headers=trip_headers,
                )

            inbound_hdrs = self._inbound_headers_sanitized(request)
            compat_fixes: list[str] = []
            outbound = dict(checked_payload)
            if eff_policy.compat_normalizer_enabled:
                outbound, inbound_hdrs, compat_report = self.compat_normalizer.normalize(
                    outbound,
                    inbound_hdrs,
                    backend="gemini",
                    model=model_name,
                    api_style="gemini",
                )
                compat_fixes = list(compat_report.fixes)

            upstream_url, headers, gemini_body = build_gemini_request(
                model=model_name,
                payload=outbound,
                upstream=self.settings.gemini_upstream,
                api_key=self.settings.gemini_api_key,
                inbound_headers=inbound_hdrs,
                stream=is_stream,
            )
            serialized = json.dumps(gemini_body, sort_keys=True, ensure_ascii=False).encode("utf-8")
            overhead_ms = round((time.perf_counter() - t0) * 1000, 2)
            resp_headers = {
                "X-CacheSurgeon-Route": f"gemini:{model_name}",
                "X-CacheSurgeon-Secrets-Redacted": str(secret_report.count),
                "X-CacheSurgeon-Breaker": verdict.action,
                "X-CacheSurgeon-Overhead-Ms": str(overhead_ms),
            }
            if compat_fixes:
                resp_headers["X-CacheSurgeon-Compat-Fixes"] = ",".join(compat_fixes)

            should_rehydrate = eff_policy.secret_vault_mode == "reversible" and (
                secret_report.count > 0 or self.vault.has_session_tokens(session_id)
            )
            prefix_hash = hashlib.sha256(
                json.dumps(gemini_body, sort_keys=True, ensure_ascii=False).encode("utf-8")
            ).hexdigest()[:16]

            if is_stream:
                req = self._client.build_request("POST", upstream_url, content=serialized, headers=headers)
                try:
                    resp = await self._client.send(req, stream=True)
                except httpx.TimeoutException as exc:
                    raise HTTPException(status_code=504, detail="Upstream provider request timed out.") from exc
                except httpx.HTTPError as exc:
                    raise HTTPException(status_code=502, detail=f"Upstream provider error: {exc}") from exc

                rehydrator = (
                    StreamRehydrator(self.vault, session_id, json_escape=True)
                    if should_rehydrate
                    else None
                )

                async def _gem_stream() -> AsyncIterator[bytes]:
                    last_parsed: dict[str, Any] = {}
                    buf = ""
                    try:
                        async for chunk in resp.aiter_bytes():
                            text = chunk.decode("utf-8", errors="ignore")
                            buf += text
                            while "\n" in buf:
                                raw_line, buf = buf.split("\n", 1)
                                line = raw_line.strip()
                                if line.startswith("data:") and line != "data: [DONE]":
                                    try:
                                        parsed = json.loads(line[5:].lstrip())
                                        if isinstance(parsed, dict) and isinstance(parsed.get("usageMetadata"), dict):
                                            last_parsed = parsed
                                    except json.JSONDecodeError:
                                        pass
                            if text:
                                if rehydrator is not None:
                                    out_text = rehydrator.feed(text)
                                    if out_text:
                                        yield out_text.encode("utf-8")
                                else:
                                    yield chunk
                        if buf:
                            tail_line = buf.strip()
                            if tail_line.startswith("data:") and tail_line != "data: [DONE]":
                                try:
                                    parsed = json.loads(tail_line[5:].lstrip())
                                    if isinstance(parsed, dict) and isinstance(parsed.get("usageMetadata"), dict):
                                        last_parsed = parsed
                                except json.JSONDecodeError:
                                    pass
                        if rehydrator is not None:
                            tail = rehydrator.flush()
                            if tail:
                                yield tail.encode("utf-8")
                    finally:
                        try:
                            await resp.aclose()
                        finally:
                            if not has_explicit_session:
                                self.vault.clear_session(session_id)
                                self.provenance_guard.clear_session(session_id)
                        um = _extract_usage_metrics(last_parsed, "gemini", api_style="gemini")
                        raw_usd, actual_usd, saved_usd = estimate_costs(
                            model=f"gemini:{model_name}",
                            prompt_tokens=um.prompt_tokens,
                            cached_tokens=um.cached_tokens,
                            completion_tokens=um.completion_tokens,
                        )
                        self.breaker.record_spend(budget_session, actual_usd, principal_id=principal_key)
                        if um.usage_observed and (um.prompt_tokens + um.completion_tokens) > 0:
                            self.breaker.record_tokens(budget_session, um.prompt_tokens + um.completion_tokens)
                        total_ms = round((time.perf_counter() - t0) * 1000)
                        req_id = self.ledger.record_request(
                            {
                                "session_id": session_id,
                                "seat_id": seat_id,
                                "team": team,
                                "principal_role": principal_role,
                                "identity_verified": identity_verified,
                                "repo": repo,
                                "provider": "gemini",
                                "backend": "gemini",
                                "compat_fixes": compat_fixes,
                                "original_model": model_name,
                                "target_model": model_name,
                                "route_reason": "gemini_native_passthrough",
                                "prompt_tokens": um.prompt_tokens,
                                "cached_tokens": um.cached_tokens,
                                "completion_tokens": um.completion_tokens,
                                "is_stream": True,
                                "usage_observed": um.usage_observed,
                                "raw_cost_usd": raw_usd,
                                "actual_cost_usd": actual_usd,
                                "saved_usd": saved_usd,
                                "ttft_ms": total_ms,
                                "total_ms": total_ms,
                                "proxy_overhead_ms": overhead_ms,
                                "budget_session": budget_session,
                                "secrets_redacted": secret_report.count,
                                "breaker_action": verdict.action,
                            }
                        )
                        FlightRecorder(self.ledger).record_turn(
                            session_id=session_id,
                            request_id=req_id,
                            model=model_name,
                            prefix_hash=prefix_hash,
                            policy=eff_policy,
                            actual_cost_usd=actual_usd,
                            saved_usd=saved_usd,
                            secrets_redacted=secret_report.count,
                            tools_blocked=0,
                            breaker_action=verdict.action,
                            failover_reason="",
                        )
                        self._emit_request_telemetry(
                            session_id=session_id,
                            seat_id=seat_id,
                            team=team,
                            role=principal_role,
                            repo=repo,
                            model=model_name,
                            backend="gemini",
                            region="",
                            um=um,
                            raw_usd=raw_usd,
                            actual_usd=actual_usd,
                            saved_usd=saved_usd,
                            tool_result_tokens_saved=0,
                            schema_tokens_saved=0,
                            policy=eff_policy,
                            compat_fixes=compat_fixes,
                            breaker_action=verdict.action,
                        )

                cleanup_delegated = True
                return StreamingResponse(
                    _gem_stream(),
                    status_code=resp.status_code,
                    media_type=resp.headers.get("content-type") or "text/event-stream",
                    headers=resp_headers,
                )

            try:
                upstream_resp = await self._client.post(upstream_url, content=serialized, headers=headers)
            except httpx.TimeoutException as exc:
                raise HTTPException(status_code=504, detail="Upstream provider request timed out.") from exc
            except httpx.HTTPError as exc:
                raise HTTPException(status_code=502, detail=f"Upstream provider error: {exc}") from exc

            raw_text = upstream_resp.text
            try:
                resp_json = json.loads(raw_text)
            except json.JSONDecodeError:
                resp_json = {}

            tools_blocked_count = 0
            if isinstance(resp_json, dict) and isinstance(resp_json.get("candidates"), list):
                firewall = ToolCallFirewall(
                    self.ledger.quarantined_tool_names(session_id),
                    policy_pack=self.policy_pack,
                    read_only_mode=eff_policy.read_only_mode,
                )
                rehydrate_fn = (
                    (lambda s: self.vault.rehydrate_text(s, session_id))
                    if should_rehydrate
                    else None
                )
                modified = False
                for cand in resp_json["candidates"]:
                    if not isinstance(cand, dict):
                        continue
                    content = cand.get("content")
                    parts = content.get("parts") if isinstance(content, dict) else None
                    if not isinstance(parts, list):
                        continue
                    new_parts: list[Any] = []
                    for part in parts:
                        fc = part.get("functionCall") if isinstance(part, dict) else None
                        if isinstance(fc, dict):
                            fc_name = str(fc.get("name") or "")
                            fc_args = fc.get("args") if isinstance(fc.get("args"), dict) else {}
                            synth = {
                                "content": [
                                    {"type": "tool_use", "id": "gem_fc", "name": fc_name, "input": fc_args}
                                ],
                                "stop_reason": "tool_use",
                            }
                            synth_out, fw_rep = await firewall.inspect_response_async(
                                synth,
                                provider="anthropic",
                                mode=eff_policy.tool_firewall_mode,
                                rehydrate_fn=rehydrate_fn,
                            )
                            self._record_tool_firewall_incidents(
                                fw_rep,
                                session_id=session_id,
                                seat_id=seat_id,
                                repo=repo,
                                team=team,
                                role=principal_role,
                                policy=eff_policy,
                                is_stream=False,
                            )
                            if fw_rep.blocked_count > 0:
                                tools_blocked_count += fw_rep.blocked_count
                                notice = synth_out["content"][0].get("text", "[BLOCKED]")
                                new_parts.append({"text": notice})
                                modified = True
                                continue
                        new_parts.append(part)
                    if modified:
                        content["parts"] = new_parts
                if modified:
                    raw_text = json.dumps(resp_json, ensure_ascii=False)
                    resp_headers["X-CacheSurgeon-Tools-Blocked"] = str(tools_blocked_count)

            if should_rehydrate:
                raw_text = self.vault.rehydrate_text(raw_text, session_id, json_escape=True)

            um = _extract_usage_metrics(
                resp_json if isinstance(resp_json, dict) else {}, "gemini", api_style="gemini"
            )
            raw_usd, actual_usd, saved_usd = estimate_costs(
                model=f"gemini:{model_name}",
                prompt_tokens=um.prompt_tokens,
                cached_tokens=um.cached_tokens,
                completion_tokens=um.completion_tokens,
            )
            self.breaker.record_spend(budget_session, actual_usd, principal_id=principal_key)
            if um.usage_observed and (um.prompt_tokens + um.completion_tokens) > 0:
                self.breaker.record_tokens(budget_session, um.prompt_tokens + um.completion_tokens)
            total_ms = round((time.perf_counter() - t0) * 1000)
            req_id = self.ledger.record_request(
                {
                    "session_id": session_id,
                    "seat_id": seat_id,
                    "team": team,
                    "principal_role": principal_role,
                    "identity_verified": identity_verified,
                    "repo": repo,
                    "provider": "gemini",
                    "backend": "gemini",
                    "compat_fixes": compat_fixes,
                    "original_model": model_name,
                    "target_model": model_name,
                    "route_reason": "gemini_native_passthrough",
                    "prompt_tokens": um.prompt_tokens,
                    "cached_tokens": um.cached_tokens,
                    "completion_tokens": um.completion_tokens,
                    "is_stream": False,
                    "usage_observed": um.usage_observed,
                    "raw_cost_usd": raw_usd,
                    "actual_cost_usd": actual_usd,
                    "saved_usd": saved_usd,
                    "ttft_ms": total_ms,
                    "total_ms": total_ms,
                    "proxy_overhead_ms": overhead_ms,
                    "budget_session": budget_session,
                    "secrets_redacted": secret_report.count,
                    "tools_blocked": tools_blocked_count,
                    "breaker_action": verdict.action,
                }
            )
            FlightRecorder(self.ledger).record_turn(
                session_id=session_id,
                request_id=req_id,
                model=model_name,
                prefix_hash=prefix_hash,
                policy=eff_policy,
                actual_cost_usd=actual_usd,
                saved_usd=saved_usd,
                secrets_redacted=secret_report.count,
                tools_blocked=tools_blocked_count,
                breaker_action=verdict.action,
                failover_reason="",
            )
            self._emit_request_telemetry(
                session_id=session_id,
                seat_id=seat_id,
                team=team,
                role=principal_role,
                repo=repo,
                model=model_name,
                backend="gemini",
                region="",
                um=um,
                raw_usd=raw_usd,
                actual_usd=actual_usd,
                saved_usd=saved_usd,
                tool_result_tokens_saved=0,
                schema_tokens_saved=0,
                policy=eff_policy,
                compat_fixes=compat_fixes,
                breaker_action=verdict.action,
            )
            for k, v in _passthrough_response_headers(upstream_resp.headers).items():
                resp_headers.setdefault(k, v)
            return Response(
                content=raw_text.encode("utf-8"),
                status_code=upstream_resp.status_code,
                media_type=upstream_resp.headers.get("content-type") or "application/json",
                headers=resp_headers,
            )
        finally:
            if not has_explicit_session and not cleanup_delegated:
                self.vault.clear_session(session_id)
                self.provenance_guard.clear_session(session_id)

    async def handle_count_tokens(self, request: Request) -> Response:
        """Side-effect-free Anthropic /v1/messages/count_tokens preview & passthrough."""
        assert self._client is not None
        try:
            raw_payload = await request.json()
        except Exception as exc:
            raise HTTPException(status_code=400, detail="Malformed JSON request body.") from exc
        if not isinstance(raw_payload, dict):
            raise HTTPException(status_code=400, detail="Request body must be a JSON object.")
        session_id, _ = self._request_session(request, raw_payload)

        scrubbed_payload, _ = self.vault.scrub_payload(
            raw_payload,
            session_id=session_id,
            mode=self.policy.secret_vault_mode,
            redact_pii=self.policy.redact_pii,
            dry_run=True,
        )
        processed_payload, _ = self.tool_result_surgeon.process(
            scrubbed_payload,
            provider="anthropic",
            api_style="messages",
            compaction_mode=self.policy.tool_result_compaction_mode,
            max_chars=self.policy.tool_result_max_chars,
            injection_mode=self.policy.tool_result_injection_mode,
            trailing_only=self.policy.tool_result_compact_trailing_only,
        )
        healed_payload, _ = self.surgeon.heal(
            processed_payload,
            provider="anthropic",
            session_id=session_id,
            enabled=self.policy.prefix_surgeon_enabled,
            relocate_timestamps=self.policy.relocate_timestamps,
            inject_anthropic_cache_control=self.policy.inject_anthropic_cache_control,
            api_style="messages",
            record_history=False,
            schema_pruning_mode=self.policy.schema_pruning_mode,
            tool_allowlist=self.policy.tool_allowlist,
            tool_denylist=self.policy.tool_denylist,
            schema_compact_descriptions=self.policy.schema_compact_descriptions,
            schema_description_max_chars=self.policy.schema_description_max_chars,
        )

        base = f"{self.settings.anthropic_upstream}/v1/messages/count_tokens"
        query = request.url.query
        upstream_url = f"{base}?{query}" if query else base
        headers = self._forward_headers(request, "anthropic")
        serialized = json.dumps(healed_payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
        try:
            upstream_resp = await self._client.post(upstream_url, content=serialized, headers=headers)
        except httpx.TimeoutException as exc:
            raise HTTPException(status_code=504, detail="Upstream provider request timed out.") from exc
        except httpx.HTTPError as exc:
            raise HTTPException(status_code=502, detail=f"Upstream provider error: {exc}") from exc
        resp_headers = _passthrough_response_headers(upstream_resp.headers)
        return Response(
            content=upstream_resp.content,
            status_code=upstream_resp.status_code,
            media_type=upstream_resp.headers.get("content-type") or "application/json",
            headers=resp_headers,
        )

    async def run_demo_simulation(self) -> dict[str, Any]:
        """Executes a realistic 5-turn live simulation through the real engines (no API key needed)."""
        sim_session = f"sim-{uuid4().hex[:6]}"
        tools_order_a = [
            {"type": "function", "function": {"name": "run_tests", "parameters": {"b": 2, "a": 1}}},
            {"type": "function", "function": {"name": "edit_file", "parameters": {"path": "str"}}},
            {"type": "function", "function": {"name": "search_repo", "parameters": {"q": "str"}}},
        ]
        tools_order_b = [
            {"type": "function", "function": {"name": "search_repo", "parameters": {"q": "str"}}},
            {"type": "function", "function": {"name": "run_tests", "parameters": {"a": 1, "b": 2}}},
            {"type": "function", "function": {"name": "edit_file", "parameters": {"path": "str"}}},
        ]

        scenarios = [
            {
                "model": "claude-sonnet-4",
                "provider": "anthropic",
                "prompt_tokens": 18_400,
                "cached_tokens": 0,
                "completion_tokens": 420,
                "ttft_ms": 1480,
                "payload": {
                    "model": "claude-sonnet-4",
                    "system": "You are an autonomous SWE agent. Time: 2026-11-28T05:10:01Z request_id: req-1001abcde",
                    "tools": tools_order_a,
                    "messages": [{"role": "user", "content": "Investigate checkout tax bug in billing.py"}],
                },
            },
            {
                "model": "claude-sonnet-4",
                "provider": "anthropic",
                "prompt_tokens": 19_200,
                "cached_tokens": 18_100,
                "completion_tokens": 380,
                "ttft_ms": 390,
                "payload": {
                    "model": "claude-sonnet-4",
                    "system": "You are an autonomous SWE agent. Time: 2026-11-28T05:10:19Z request_id: req-1002fghij",
                    "tools": tools_order_b,
                    "messages": [
                        {
                            "role": "user",
                            "content": (
                                "Check .env config: "
                                + "AWS=" + "AKIA" + "IOSFODNN7EXAMPLE "
                                + "STRIPE=" + "sk-live-" + "9876543210abcdefghijkl "
                                + "DB=postgres://admin:s3cr3t@prod.db:5432/app contact=cto@acme.io"
                            ),
                        },
                    ],
                },
            },
            {
                "model": "gpt-4.1",
                "provider": "openai",
                "prompt_tokens": 22_500,
                "cached_tokens": 21_400,
                "completion_tokens": 310,
                "ttft_ms": 340,
                "payload": {
                    "model": "gpt-4.1",
                    "tools": tools_order_a,
                    "messages": [
                        {"role": "system", "content": "Autonomous agent. Current time: 2026-11-28T05:10:42"},
                        {"role": "assistant", "tool_calls": [{"function": {"name": "run_tests", "arguments": '{"cmd":"pytest tests/test_billing.py"}'}}]},
                        {"role": "tool", "content": "FAILED tests/test_billing.py::test_tax - AssertionError: expected 108.25 got 108.00"},
                    ],
                },
            },
            {
                "model": "gpt-4.1",
                "provider": "openai",
                "prompt_tokens": 24_100,
                "cached_tokens": 22_800,
                "completion_tokens": 290,
                "ttft_ms": 320,
                "payload": {
                    "model": "gpt-4.1",
                    "tools": tools_order_b,
                    "messages": [
                        {"role": "system", "content": "Autonomous agent. Current time: 2026-11-28T05:11:03"},
                        {"role": "assistant", "tool_calls": [{"function": {"name": "run_tests", "arguments": '{"cmd":"pytest tests/test_billing.py"}'}}]},
                        {"role": "tool", "content": "FAILED tests/test_billing.py::test_tax - AssertionError: expected 108.25 got 108.00"},
                    ],
                },
            },
            {
                "model": "gpt-4.1",
                "provider": "openai",
                "prompt_tokens": 26_800,
                "cached_tokens": 25_100,
                "completion_tokens": 260,
                "ttft_ms": 310,
                "payload": {
                    "model": "gpt-4.1",
                    "tools": tools_order_a,
                    "messages": [
                        {"role": "system", "content": "Autonomous agent. Current time: 2026-11-28T05:11:29"},
                        {"role": "assistant", "tool_calls": [{"function": {"name": "run_tests", "arguments": '{"cmd":"pytest tests/test_billing.py"}'}}]},
                        {"role": "tool", "content": "FAILED tests/test_billing.py::test_tax - AssertionError: expected 108.25 got 108.00"},
                    ],
                },
            },
        ]

        for step in scenarios:
            scrubbed, secret_rep = self.vault.scrub_payload(
                step["payload"],
                session_id=sim_session,
                mode=self.policy.secret_vault_mode,
                redact_pii=self.policy.redact_pii,
            )
            if secret_rep.count > 0:
                self.ledger.record_incident(
                    session_id=sim_session,
                    kind="secret_redacted",
                    severity="high",
                    summary=f"Blocked {secret_rep.count} leaked credentials/PII ({', '.join(secret_rep.categories)}) before cloud egress.",
                    meta={"categories": secret_rep.categories, "count": secret_rep.count},
                    is_demo=True,
                )

            checked, verdict = self.breaker.evaluate(
                scrubbed,
                session_id=sim_session,
                enabled=self.policy.circuit_breaker_enabled,
                action=self.policy.breaker_action,
                repeat_threshold=self.policy.loop_repeat_threshold,
                max_session_usd=self.policy.max_session_usd,
            )
            if verdict.triggered:
                self.ledger.record_incident(
                    session_id=sim_session,
                    kind="breaker_tripped" if verdict.action == "trip" else "loop_pivoted",
                    severity="critical" if verdict.action == "trip" else "medium",
                    summary=verdict.reason,
                    meta={"action": verdict.action, "repeats": verdict.repeat_count},
                    is_demo=True,
                )

            _, heal_rep = self.surgeon.heal(
                checked,
                provider=step["provider"],
                session_id=f"{sim_session}-{step['provider']}",
                enabled=self.policy.prefix_surgeon_enabled,
                relocate_timestamps=self.policy.relocate_timestamps,
                inject_anthropic_cache_control=self.policy.inject_anthropic_cache_control,
            )

            assumed_unhealed = 0 if (heal_rep.cache_miss_prevented or step["cached_tokens"] > 0) else 0
            raw_usd, actual_usd, saved_usd = estimate_costs(
                model=step["model"],
                prompt_tokens=step["prompt_tokens"],
                cached_tokens=step["cached_tokens"],
                completion_tokens=step["completion_tokens"],
                assumed_unhealed_cached_tokens=assumed_unhealed,
            )
            self.breaker.record_spend(sim_session, actual_usd)
            self.ledger.record_request(
                {
                    "session_id": sim_session,
                    "provider": step["provider"],
                    "original_model": step["model"],
                    "target_model": step["model"],
                    "route_reason": "demo_simulation",
                    "prompt_tokens": step["prompt_tokens"],
                    "cached_tokens": step["cached_tokens"],
                    "completion_tokens": step["completion_tokens"],
                    "raw_cost_usd": raw_usd,
                    "actual_cost_usd": actual_usd,
                    "saved_usd": saved_usd,
                    "ttft_ms": step["ttft_ms"],
                    "total_ms": step["ttft_ms"] + 650,
                    "raw_prefix_hash": heal_rep.raw_prefix_hash,
                    "healed_prefix_hash": heal_rep.healed_prefix_hash,
                    "fixes_applied": heal_rep.fixes_applied,
                    "cache_miss_prevented": heal_rep.cache_miss_prevented,
                    "secrets_redacted": secret_rep.count,
                    "breaker_action": verdict.action,
                    "raw_preview": heal_rep.raw_preview,
                    "healed_preview": heal_rep.healed_preview,
                    "is_demo": True,
                }
            )
            self.broadcast({"type": "update", "snapshot": self.snapshot()})
            await asyncio.sleep(0.05)

        return self.snapshot()


def create_app(settings: CacheSurgeonSettings | None = None) -> FastAPI:
    """Creates the FastAPI CacheSurgeon proxy + Power-Grid Telemetry Cockpit app."""
    cfg = settings or CacheSurgeonSettings()
    runtime = CacheSurgeonRuntime(cfg)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        await runtime.startup()
        try:
            yield
        finally:
            await runtime.shutdown()

    app = FastAPI(title="CacheSurgeon Gateway", version=__version__, lifespan=lifespan)
    app.state.runtime = runtime

    if cfg.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=cfg.cors_origins,
            allow_credentials=True,
            allow_methods=["GET", "POST", "OPTIONS"],
            allow_headers=["*"],
        )

    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next: Any) -> Response:
        if cfg.origin_secret:
            is_health = request.url.path == "/api/health" and request.method in {"GET", "HEAD", "OPTIONS"}
            if not is_health:
                provided = request.headers.get("x-cachesurgeon-origin-auth", "").strip()
                if not provided or not hmac.compare_digest(provided, cfg.origin_secret):
                    resp = JSONResponse(status_code=403, content={"detail": "Direct origin access forbidden."})
                    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
                    resp.headers.setdefault("X-Frame-Options", "DENY")
                    resp.headers.setdefault("Referrer-Policy", "no-referrer")
                    resp.headers.setdefault("X-CacheSurgeon-Version", __version__)
                    return resp
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("X-CacheSurgeon-Version", __version__)
        return response

    async def _resolve_identity(request: Request) -> VerifiedPrincipal | None:
        try:
            return await runtime.identity_resolver.resolve(
                request.headers, proxy_api_keys=cfg.proxy_api_keys
            )
        except JWTVerificationError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc

    def _matches_admin_token(request: Request) -> bool:
        if not cfg.admin_token:
            return False
        auth = request.headers.get("authorization", "")
        bearer = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
        header_tok = request.headers.get("x-cachesurgeon-admin-token", "").strip()
        query_tok = request.query_params.get("token", "").strip()
        candidate = header_tok or bearer or query_tok
        return bool(candidate and hmac.compare_digest(candidate, cfg.admin_token))

    async def _require_role(request: Request, *, role_check: Any, role_label: str) -> None:
        if _matches_admin_token(request):
            request.state.viewer_role = "admin"
            request.state.can_mutate = True
            return
        has_jwt_hdr = bool(request.headers.get("x-cachesurgeon-jwt", "").strip())
        has_cs_key = bool(request.headers.get("x-cachesurgeon-key", "").strip())
        auth_hdr = request.headers.get("authorization", "").strip()
        bearer_val = auth_hdr[7:].strip() if auth_hdr.lower().startswith("bearer ") else ""
        bearer_is_jwt = bool(bearer_val and bearer_val.count(".") == 2)
        if runtime.identity_resolver.enabled and (has_jwt_hdr or bearer_is_jwt or has_cs_key or bearer_val):
            principal = await _resolve_identity(request)
            if principal is not None:
                if role_check(principal):
                    request.state.verified_principal = principal
                    request.state.viewer_role = principal.role
                    request.state.can_mutate = is_admin_role(principal)
                    return
                raise HTTPException(status_code=403, detail=f"{role_label} role required.")
        if cfg.oidc_required:
            principal = await _resolve_identity(request)
            if principal is not None and role_check(principal):
                request.state.verified_principal = principal
                request.state.viewer_role = principal.role
                request.state.can_mutate = is_admin_role(principal)
                return
            raise HTTPException(status_code=403, detail=f"{role_label} role required.")
        if not cfg.admin_token:
            if cfg.proxy_api_keys:
                raise HTTPException(status_code=403, detail="Configure an administrator token for team access.")
            # Explicit local single-user no-auth mode
            request.state.viewer_role = "admin"
            request.state.can_mutate = True
            return
        raise HTTPException(status_code=401, detail="Invalid or missing admin token.")

    def _viewer_snapshot(request: Request, snap: dict[str, Any]) -> dict[str, Any]:
        out = dict(snap)
        principal = getattr(request.state, "verified_principal", None)
        if principal is not None:
            out["viewer_role"] = principal.role
            out["can_mutate"] = is_admin_role(principal)
        elif hasattr(request.state, "can_mutate"):
            out["viewer_role"] = str(getattr(request.state, "viewer_role", "unknown"))
            out["can_mutate"] = bool(request.state.can_mutate)
        else:
            # Fail closed if authorization metadata was not explicitly established.
            out["viewer_role"] = "unknown"
            out["can_mutate"] = False
        return out

    async def _require_admin(request: Request) -> None:
        await _require_role(request, role_check=is_admin_role, role_label="Admin")

    async def _require_finops_or_admin(request: Request) -> None:
        await _require_role(request, role_check=is_finops_role, role_label="FinOps or Admin")

    def _require_proxy_key(request: Request) -> None:
        if not cfg.proxy_api_keys:
            return
        cs_key = request.headers.get("x-cachesurgeon-key", "").strip()
        auth = request.headers.get("authorization", "")
        bearer = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
        candidate = cs_key or bearer
        if not any(hmac.compare_digest(candidate, valid) for valid in cfg.proxy_api_keys):
            raise HTTPException(status_code=401, detail="Invalid or missing CacheSurgeon proxy key.")
        request.state.proxy_principal = runtime.sentinel_verifier.principal_scope(candidate)
        if bearer and any(hmac.compare_digest(bearer, valid) for valid in cfg.proxy_api_keys):
            request.state.proxy_key_via_bearer = True

    async def _authenticate_proxy_request(request: Request) -> None:
        if runtime.identity_resolver.enabled:
            principal = await _resolve_identity(request)
            if principal is not None:
                request.state.verified_principal = principal
                request.state.proxy_principal = principal.subject
                if principal.authenticated_via_bearer:
                    # Never forward OIDC JWT or mapped proxy API key to upstream provider
                    request.state.proxy_key_via_bearer = True
                return
        _require_proxy_key(request)

    if WEB_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(WEB_DIR)), name="static")

    @app.get("/", response_class=HTMLResponse)
    async def home() -> HTMLResponse:
        index_path = WEB_DIR / "index.html"
        if not index_path.exists():
            raise HTTPException(status_code=404, detail="Cockpit UI not found")
        return HTMLResponse(index_path.read_text(encoding="utf-8"))

    _HEALTH_CORS_HEADERS = {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": "GET, OPTIONS",
        "Access-Control-Allow-Headers": "*",
        "Access-Control-Allow-Private-Network": "true",
        "Vary": "Origin",
    }

    @app.get("/api/health")
    async def health() -> JSONResponse:
        return JSONResponse(
            {"status": "ok", "product": "cachesurgeon", "version": __version__},
            headers=_HEALTH_CORS_HEADERS,
        )

    @app.head("/api/health")
    async def health_head() -> Response:
        return Response(status_code=200, headers=_HEALTH_CORS_HEADERS)

    @app.options("/api/health")
    async def health_preflight() -> Response:
        return Response(status_code=204, headers=_HEALTH_CORS_HEADERS)

    @app.get("/metrics", response_class=PlainTextResponse)
    async def prometheus_metrics(request: Request) -> PlainTextResponse:
        await _require_admin(request)
        return PlainTextResponse(
            runtime.ledger.prometheus_metrics(runtime.ttl_warmer.stats()),
            media_type="text/plain; version=0.0.4; charset=utf-8",
        )

    @app.get("/api/metrics")
    async def metrics(request: Request) -> dict[str, Any]:
        await _require_finops_or_admin(request)
        return _viewer_snapshot(request, runtime.snapshot())

    @app.get("/api/finops/export")
    async def finops_export(
        request: Request,
        format: str = "json",
        days: int = 30,
        include_demo: bool = False,
        team: str = "",
        seat: str = "",
    ) -> Response:
        await _require_finops_or_admin(request)
        if int(days) < 1:
            raise HTTPException(status_code=400, detail="days must be >= 1.")
        report = runtime.ledger.finops_chargeback(
            days=int(days),
            include_demo=bool(include_demo),
            team=team.strip() or None,
            seat=seat.strip() or None,
        )
        fmt = (format or "json").strip().lower()
        if fmt not in ("json", "csv"):
            raise HTTPException(
                status_code=400,
                detail=f"Unsupported FinOps export format '{fmt}'. Use 'json' or 'csv'.",
            )
        if fmt == "csv":
            csv_text = finops_chargeback_csv(report)
            return Response(
                content=csv_text.encode("utf-8"),
                media_type="text/csv; charset=utf-8",
                headers={"Content-Disposition": 'attachment; filename="cachesurgeon-finops.csv"'},
            )
        return JSONResponse(report)

    @app.post("/api/policies")
    async def update_policies(request: Request) -> dict[str, Any]:
        await _require_admin(request)
        try:
            raw = await request.json()
        except Exception as exc:
            raise HTTPException(status_code=400, detail="Malformed JSON policy payload.") from exc
        if not isinstance(raw, dict):
            raise HTTPException(status_code=422, detail="Policy payload must be a JSON object.")
        read_only_keys = frozenset({"custom_policy_hash"})
        merged = runtime.policy.model_dump()
        ignored: list[str] = []
        for k, v in raw.items():
            if k in read_only_keys or k not in merged:
                ignored.append(str(k))
            else:
                merged[k] = v
        if ignored:
            logger.warning(
                "Ignoring unrecognized policy key(s) in POST /api/policies: %s",
                ", ".join(sorted(ignored)),
            )
        try:
            new_policy = GuardrailPolicy(**merged)
        except (ValidationError, ValueError) as exc:
            raise HTTPException(status_code=422, detail=f"Invalid policy configuration: {exc}") from exc
        prev_policy = runtime.policy
        runtime.policy = new_policy
        if (
            prev_policy.refusal_fallback_model != new_policy.refusal_fallback_model
            or prev_policy.failover_on_refusal != new_policy.failover_on_refusal
            or prev_policy.refusal_sticky_threshold != new_policy.refusal_sticky_threshold
            or prev_policy.refusal_sticky_ttl_seconds != new_policy.refusal_sticky_ttl_seconds
        ):
            runtime._refusal_strikes.clear()
        runtime._hydrate_cache_writes()
        if hasattr(runtime.ledger, "save_active_policy"):
            runtime.ledger.save_active_policy(runtime.policy.model_dump())
        snap = runtime.snapshot()
        runtime.broadcast({"type": "policy_updated", "snapshot": snap})
        if ignored:
            sorted_ignored = sorted(ignored)
            resp_snap = {**snap, "ignored_policy_keys": sorted_ignored}
            return JSONResponse(
                content=resp_snap,
                headers={"X-CacheSurgeon-Ignored-Policy-Keys": ",".join(sorted_ignored)},
            )
        return snap

    @app.post("/api/license")
    async def apply_license(req: LicenseApplyRequest, request: Request) -> dict[str, Any]:
        await _require_admin(request)
        status = runtime.apply_license(req.license_key, req.public_key_b64)
        return {"license": status.__dict__, "snapshot": runtime.snapshot()}

    _MAX_BILLING_WEBHOOK_BYTES = 1024 * 1024

    @app.post("/api/webhooks/billing")
    async def billing_webhook(request: Request) -> dict[str, Any]:
        if not cfg.webhook_secret or not cfg.vendor_private_key_b64:
            raise HTTPException(
                status_code=503,
                detail="Billing webhook provisioning is not configured on this instance.",
            )
        cl_hdr = request.headers.get("content-length")
        if cl_hdr is not None:
            try:
                cl_val = int(cl_hdr)
            except ValueError:
                raise HTTPException(status_code=400, detail="Invalid Content-Length header.")
            if cl_val < 0:
                raise HTTPException(status_code=400, detail="Invalid Content-Length header.")
            if cl_val > _MAX_BILLING_WEBHOOK_BYTES:
                raise HTTPException(status_code=413, detail="Webhook payload exceeds 1 MiB limit.")
        chunks: list[bytes] = []
        total_bytes = 0
        async for chunk in request.stream():
            total_bytes += len(chunk)
            if total_bytes > _MAX_BILLING_WEBHOOK_BYTES:
                raise HTTPException(status_code=413, detail="Webhook payload exceeds 1 MiB limit.")
            chunks.append(chunk)
        raw_body = b"".join(chunks)
        sig_header = (
            request.headers.get("stripe-signature")
            or request.headers.get("x-signature")
            or request.headers.get("x-cachesurgeon-signature")
            or ""
        )
        if not verify_hmac_signature(raw_body, cfg.webhook_secret, sig_header):
            raise HTTPException(status_code=401, detail="Invalid webhook HMAC signature.")
        try:
            event = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise HTTPException(status_code=400, detail="Malformed webhook JSON payload.") from exc
        if not isinstance(event, dict):
            raise HTTPException(status_code=400, detail="Webhook payload must be a JSON object.")
        event_id = str(event.get("id") or "").strip()
        event_type = str(event.get("type") or "").strip()
        try:
            result = provision_from_webhook(event, cfg.vendor_private_key_b64)
        except SubscriptionMetadataError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        if result.get("ignored") or not result.get("provisioned"):
            return result
        live_stripe = is_live_stripe_order(event)
        if live_stripe and not can_deliver_to_buyer(cfg.email_from, result["customer_email"]):
            raise HTTPException(status_code=503, detail="Live license delivery requires a buyer and production sender.")
        if (not cfg.resend_api_key
                or ("onboarding@resend.dev" in cfg.email_from.lower() and not cfg.owner_email)
                or not (result["customer_email"] or cfg.owner_email)):
            raise HTTPException(status_code=503, detail="License email delivery is not configured. Please retry later.")
        data_obj = event.get("data", {}).get("object", {})
        if event_type.startswith("checkout.session."):
            if not event_id or not data_obj.get("id"):
                raise HTTPException(status_code=400, detail="Checkout event identifiers are required.")
            resource = f"checkout/{data_obj['id']}"
        elif event_type == "invoice.paid" and data_obj.get("id"):
            resource = f"invoice/{data_obj['id']}"
        else:
            resource = f"event/{event_id or uuid4().hex}"
        fulfillment_id = f"{event.get('livemode', False)}/{resource}"
        cipher = fulfillment_cipher(cfg.vendor_private_key_b64)
        delivery_settings = {
            "email_from": cfg.email_from,
            "owner_email": cfg.owner_email,
            "billing_portal_url": cfg.billing_portal_url,
        }
        encrypted = cipher.encrypt(json.dumps({
            "result": result, "delivery_settings": delivery_settings,
        }).encode()).decode()
        record = runtime.ledger.prepare_billing_fulfillment(
            fulfillment_id, event_id, encrypted,
            {**result, "key_fingerprint": hashlib.sha256(result["license_key"].encode()).hexdigest()[:16]},
        )
        if record is None or record["status"] == "sent":
            return {
                "provisioned": False,
                "duplicate": True,
                "event_id": event_id,
                "event_type": event_type,
            }
        token = runtime.ledger.claim_billing_delivery(fulfillment_id)
        if token is None:
            raise HTTPException(status_code=503, detail="License delivery is in progress. Please retry.")
        sent = False
        try:
            stored = json.loads(cipher.decrypt(record["payload_encrypted"].encode()))
            # Never substitute a new key or send a stale one to a different live buyer.
            if live_stripe:
                queued = stored["result"]
                sender = stored["delivery_settings"]["email_from"]
                fields = ("customer_email", "tier", "seats", "valid_days")
                if not can_deliver_to_buyer(sender, queued["customer_email"]) or any(
                    queued[field] != result[field] for field in fields
                ):
                    raise HTTPException(status_code=503, detail="Stored live delivery requires reconciliation.")
            result = stored["result"]
            result["email_delivery"] = await send_license_email(
                result, resend_api_key=cfg.resend_api_key,
                **stored["delivery_settings"],
                idempotency_key="cachesurgeon-license/" + hashlib.sha256(fulfillment_id.encode()).hexdigest(),
            )
            sent = result["email_delivery"].get("sent") is True
        finally:
            completed = runtime.ledger.finish_billing_delivery(
                fulfillment_id, token, sent=sent, event_id=event_id, event_type=event_type,
            )
        if not sent or not completed:
            raise HTTPException(status_code=503, detail="License email delivery is pending. Please retry.")
        # Never return plaintext license_key or buyer/owner PII in webhook response logs.
        raw_delivery = result.get("email_delivery") if isinstance(result.get("email_delivery"), dict) else {}
        redacted_delivery = {
            "sent": bool(raw_delivery.get("sent")),
            "mode": str(raw_delivery.get("mode") or ""),
            "resend_id": str(raw_delivery.get("resend_id") or ""),
        }
        return {
            "provisioned": True,
            "event_id": event_id,
            "event_type": result.get("event_type", event_type),
            "tier": result.get("tier"),
            "org": result.get("org"),
            "seats": result.get("seats"),
            "valid_days": result.get("valid_days"),
            "key_fingerprint": hashlib.sha256(result["license_key"].encode()).hexdigest()[:16],
            "email_delivery": redacted_delivery,
        }

    @app.post("/api/demo/simulate")
    async def demo_simulate(request: Request) -> dict[str, Any]:
        await _require_admin(request)
        return await runtime.run_demo_simulation()

    @app.post("/api/reset")
    async def reset_telemetry(request: Request) -> dict[str, Any]:
        await _require_admin(request)
        runtime.ledger.clear_all()
        runtime.surgeon = PrefixSurgeon()
        runtime.tool_result_surgeon = ToolResultSurgeon()
        runtime.vault = SecretVault()
        runtime.breaker = CircuitBreaker()
        runtime._cw_elevated_sessions.clear()
        runtime._refusal_strikes.clear()
        runtime._last_session_model.clear()
        runtime.ttl_warmer = TTLCacheWarmer()
        runtime.ttl_analyzer = PassiveTTLAnalyzer()
        runtime.rug_pull_guard = ToolRugPullGuard(ledger=runtime.ledger)
        runtime.provenance_guard = SecretProvenanceGuard(runtime.vault)
        runtime.schema_tax = SchemaTaxAdvisor(ledger=runtime.ledger)
        runtime.region_router = StickyRegionRouter()
        runtime.approval_queue.clear()
        snap = runtime.snapshot()
        runtime.broadcast({"type": "reset", "snapshot": snap})
        return snap

    @app.get("/api/approvals")
    async def list_approvals_endpoint(request: Request, status: str = "") -> dict[str, Any]:
        await _require_admin(request)
        return {
            "approvals": runtime.approval_queue.list_approvals(status=status or None),
            "pending_count": runtime.approval_queue.pending_count(),
        }

    async def _decide_approval(
        approval_id: str, request: Request, *, approved: bool
    ) -> JSONResponse:
        await _require_admin(request)
        reason = ""
        actor = "admin"
        try:
            body = await request.json()
        except Exception:
            body = None
        if isinstance(body, dict):
            if body.get("reason") is not None:
                reason = str(body.get("reason"))
            if body.get("actor") is not None and str(body.get("actor")).strip():
                actor = str(body.get("actor")).strip()
        outcome, rec = runtime.approval_queue.decide(
            approval_id,
            approved=approved,
            actor=actor,
            reason=reason,
        )
        if outcome == "not_found" or rec is None:
            raise HTTPException(status_code=404, detail=f"Approval '{approval_id}' not found.")
        if outcome == "already_decided":
            raise HTTPException(
                status_code=409,
                detail=f"Approval '{approval_id}' is already decided (status={rec.status}).",
            )
        return JSONResponse(
            status_code=200,
            content={
                "status": "approved" if approved else "denied",
                "approval": rec.to_dict(),
                "pending_count": runtime.approval_queue.pending_count(),
            },
        )

    @app.post("/api/approvals/{approval_id}/approve")
    async def approve_tool_call_endpoint(approval_id: str, request: Request) -> JSONResponse:
        return await _decide_approval(approval_id, request, approved=True)

    @app.post("/api/approvals/{approval_id}/deny")
    async def deny_tool_call_endpoint(approval_id: str, request: Request) -> JSONResponse:
        return await _decide_approval(approval_id, request, approved=False)

    @app.get("/api/sentinel/status")
    async def sentinel_status_endpoint(request: Request) -> dict[str, Any]:
        await _require_finops_or_admin(request)
        return runtime.sentinel_status()

    @app.get("/api/sentinel/pins")
    async def sentinel_pins_endpoint(request: Request) -> dict[str, Any]:
        await _require_finops_or_admin(request)
        return {"pins": runtime.ledger.list_tool_pins()}

    @app.post("/api/sentinel/pins/{tool_name}/approve")
    async def sentinel_approve_pin(tool_name: str, request: Request, session_id: str = "") -> dict[str, Any]:
        await _require_admin(request)
        ok = runtime.ledger.set_tool_pin_status(tool_name, "approved", session_id)
        if not ok:
            raise HTTPException(status_code=404, detail=f"Tool pin '{tool_name}' not found.")
        pin = runtime.ledger.get_tool_pin(tool_name, session_id)
        runtime.broadcast({"type": "update", "snapshot": runtime.snapshot()})
        return {"tool_name": tool_name, "status": "approved", "pin": pin}

    @app.post("/api/sentinel/pins/{tool_name}/quarantine")
    async def sentinel_quarantine_pin(tool_name: str, request: Request) -> dict[str, Any]:
        await _require_admin(request)
        ok = runtime.ledger.set_tool_pin_status(tool_name, "quarantined")
        if not ok:
            raise HTTPException(status_code=404, detail=f"Tool pin '{tool_name}' not found.")
        pin = runtime.ledger.get_tool_pin(tool_name)
        runtime.broadcast({"type": "update", "snapshot": runtime.snapshot()})
        return {"tool_name": tool_name, "status": "quarantined", "pin": pin}

    @app.get("/api/sentinel/forensics")
    async def sentinel_forensics_endpoint(request: Request) -> dict[str, Any]:
        await _require_finops_or_admin(request)
        report = runtime.schema_tax.build_forensics_report(runtime.ledger)
        attr = report.get("attribution")
        if isinstance(attr, dict):
            attr["seats"] = attr.get("by_seat", [])
            attr["repos"] = attr.get("by_repo", [])
        return report

    @app.post("/api/sentinel/verify")
    async def sentinel_verify_endpoint(request: Request) -> dict[str, Any]:
        await _require_admin(request)
        result = runtime.sentinel_verifier.run_verification()
        runtime.broadcast({"type": "update", "snapshot": runtime.snapshot()})
        return result.to_dict()

    @app.get("/api/sentinel/attestation")
    async def sentinel_attestation_endpoint(request: Request) -> dict[str, Any]:
        await _require_admin(request)
        return build_governance_attestation(
            policy=runtime.policy,
            ledger=runtime.ledger,
            verifier=runtime.sentinel_verifier,
            org_name=runtime.settings.org_name,
        )

    @app.post("/api/blackbox/simulate")
    async def blackbox_simulate_endpoint(request: Request) -> dict[str, Any]:
        await _require_admin(request)
        raw_bytes = await request.body()
        if raw_bytes.strip():
            try:
                raw = json.loads(raw_bytes)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=f"Invalid JSON body: {exc}") from exc
            if not isinstance(raw, dict):
                raise HTTPException(status_code=422, detail="JSON body must be an object.")
        else:
            raw = {}
        merged = runtime.policy.model_dump()
        for k, v in raw.items():
            if k in merged:
                merged[k] = v
        try:
            candidate = GuardrailPolicy(**merged)
        except (ValidationError, ValueError) as exc:
            raise HTTPException(status_code=422, detail=f"Invalid candidate policy: {exc}") from exc
        tm = PolicyTimeMachine(runtime.ledger)
        return tm.simulate_blast_radius(runtime.policy, candidate).to_dict()

    @app.post("/api/blackbox/autopilot")
    async def blackbox_autopilot_endpoint(request: Request) -> dict[str, Any]:
        await _require_admin(request)
        raw_bytes = await request.body()
        if raw_bytes.strip():
            try:
                raw = json.loads(raw_bytes)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=f"Invalid JSON body: {exc}") from exc
            if not isinstance(raw, dict):
                raise HTTPException(status_code=422, detail="JSON body must be an object.")
        else:
            raw = {}
        audit_only = bool(raw.get("audit_only", False))
        candidate: GuardrailPolicy | None = None
        if isinstance(raw.get("candidate_policy"), dict):
            merged = runtime.policy.model_dump()
            merged.update({k: v for k, v in raw["candidate_policy"].items() if k in merged})
            try:
                candidate = GuardrailPolicy(**merged)
            except (ValidationError, ValueError) as exc:
                raise HTTPException(status_code=422, detail=f"Invalid candidate policy: {exc}") from exc

        def _apply(new_pol: GuardrailPolicy) -> None:
            runtime.policy = new_pol

        autopilot = BlackBoxAutopilot(runtime.ledger, runtime.sentinel_verifier)
        res = autopilot.run_cycle(
            runtime.policy,
            candidate_policy=candidate,
            apply_callback=_apply,
            audit_only=audit_only,
        )
        if res.get("applied"):
            runtime._hydrate_cache_writes()
            if hasattr(runtime.ledger, "save_active_policy"):
                runtime.ledger.save_active_policy(runtime.policy.model_dump())
            snap = runtime.snapshot()
            runtime.broadcast({"type": "update", "snapshot": snap})
            return {**res, "snapshot": snap}
        return {**res, "snapshot": runtime.snapshot()}

    @app.post("/api/blackbox/rollback")
    async def blackbox_rollback_endpoint(request: Request) -> dict[str, Any]:
        await _require_admin(request)

        def _apply(prev_pol: GuardrailPolicy) -> None:
            runtime.policy = prev_pol

        autopilot = BlackBoxAutopilot(runtime.ledger, runtime.sentinel_verifier)
        res = autopilot.rollback_last(_apply)
        if res.get("rolled_back"):
            runtime._hydrate_cache_writes()
            if hasattr(runtime.ledger, "save_active_policy"):
                runtime.ledger.save_active_policy(runtime.policy.model_dump())
            snap = runtime.snapshot()
            runtime.broadcast({"type": "update", "snapshot": snap})
            return {**res, "snapshot": snap}
        return {**res, "snapshot": runtime.snapshot()}

    @app.get("/api/blackbox/verify-chain/{session_id}")
    async def blackbox_verify_chain_endpoint(session_id: str, request: Request) -> dict[str, Any]:
        await _require_admin(request)
        return FlightRecorder(runtime.ledger).verify_session_chain(session_id)

    @app.get("/api/blackbox/autopsy/{session_id}")
    async def blackbox_autopsy_endpoint(session_id: str, request: Request) -> dict[str, Any]:
        await _require_admin(request)
        return export_autopsy_capsule(
            session_id=session_id,
            policy=runtime.policy,
            ledger=runtime.ledger,
            verifier=runtime.sentinel_verifier,
            org_name=runtime.settings.org_name,
        )

    @app.post("/api/sentinel/simulate")
    async def sentinel_simulate_endpoint(request: Request) -> dict[str, Any]:
        await _require_admin(request)
        sim = run_sentinel_simulation(runtime)
        snap = runtime.snapshot()
        runtime.broadcast({"type": "update", "snapshot": snap})
        return {**sim, "snapshot": snap}

    @app.get("/api/receipt", response_class=HTMLResponse)
    async def executive_receipt(request: Request, scope: str = "all") -> HTMLResponse:
        await _require_admin(request)
        live_only = scope.strip().lower() == "live"
        license_status = runtime.license
        html = render_executive_receipt_html(
            org_name=license_status.org if license_status.tier != "community" else cfg.org_name,
            tier=license_status.tier,
            summary=runtime.ledger.summary(include_demo=not live_only),
            incidents=runtime.ledger.recent_incidents(20, include_demo=not live_only),
            scope="live" if live_only else "all",
        )
        return HTMLResponse(html)

    @app.get("/api/events")
    async def sse_events(request: Request) -> StreamingResponse:
        await _require_finops_or_admin(request)
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=32)
        runtime._subscribers.add(queue)

        async def _stream() -> AsyncIterator[str]:
            try:
                init_payload = {
                    "type": "init",
                    "snapshot": _viewer_snapshot(request, runtime.snapshot()),
                }
                yield f"data: {json.dumps(init_payload)}\n\n"
                while True:
                    if await request.is_disconnected():
                        break
                    try:
                        event = await asyncio.wait_for(queue.get(), timeout=15.0)
                        if isinstance(event, dict) and isinstance(event.get("snapshot"), dict):
                            # Copy per subscriber so role flags never leak across viewers.
                            event = {
                                **event,
                                "snapshot": _viewer_snapshot(request, event["snapshot"]),
                            }
                        yield f"data: {json.dumps(event)}\n\n"
                    except asyncio.TimeoutError:
                        yield ": keepalive\n\n"
            finally:
                runtime._subscribers.discard(queue)

        return StreamingResponse(
            _stream(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    @app.post("/v1/chat/completions")
    async def openai_chat_completions(request: Request) -> Response:
        await _authenticate_proxy_request(request)
        return await runtime.handle_proxy_request(
            request, incoming_provider="openai", api_style="chat_completions"
        )

    @app.post("/v1/responses")
    async def openai_responses(request: Request) -> Response:
        await _authenticate_proxy_request(request)
        return await runtime.handle_proxy_request(
            request, incoming_provider="openai", api_style="responses"
        )

    @app.post("/v1/messages")
    async def anthropic_messages(request: Request) -> Response:
        await _authenticate_proxy_request(request)
        return await runtime.handle_proxy_request(
            request, incoming_provider="anthropic", api_style="messages"
        )

    @app.post("/v1/messages/count_tokens")
    async def anthropic_count_tokens(request: Request) -> Response:
        await _authenticate_proxy_request(request)
        return await runtime.handle_count_tokens(request)

    @app.post("/v1beta/models/{model_action:path}")
    async def gemini_native_models(model_action: str, request: Request) -> Response:
        await _authenticate_proxy_request(request)
        return await runtime.handle_gemini_native(request, model_action)

    return app
