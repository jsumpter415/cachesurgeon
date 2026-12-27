"""Active MCP Security Gateway Engine (JSON-RPC 2.0 client/server interception).

Reuses CacheSurgeon's existing v0.5.0 engine and sentinel primitives without duplication:
- PolicyPack / extract_mcp_tool_annotations
- ApprovalQueue (fail-closed Human-in-the-Loop gating)
- ToolCallFirewall & _scrub_preview
- ToolRugPullGuard (per-tool pinning + semantic-diff quarantine)
- ToolResultSurgeon, _scan_injections, _apply_sanitization
- SecretVault (mode='redact' permanent secret/PII scrubbing)
- SecretProvenanceGuard (multi-turn exfiltration detection)
- TelemetryLedger & FlightRecorder (Merkle-chained audit log)
"""

from __future__ import annotations

import base64
import copy
import fnmatch
import inspect
import json
import re
import urllib.parse
from collections import OrderedDict
from collections.abc import Callable, Sequence
from typing import Any

from cachesurgeon.config import GuardrailPolicy
from cachesurgeon.engine.approval_queue import ApprovalQueue
from cachesurgeon.engine.policy_pack import PolicyPack, extract_mcp_tool_annotations
from cachesurgeon.engine.secret_vault import SecretVault
from cachesurgeon.engine.tool_firewall import (
    ToolCallFirewall,
    _decode_literal_unicode_escapes,
    _scrub_preview,
    is_destructive_tool_name,
    is_mutating_tool_name,
)
from cachesurgeon.engine.tool_result_surgeon import (
    ToolResultSurgeon,
    _apply_sanitization,
    _scan_injections,
)
from cachesurgeon.sentinel.blackbox import FlightRecorder
from cachesurgeon.sentinel.provenance_guard import SecretProvenanceGuard
from cachesurgeon.sentinel.rug_pull_guard import ToolRugPullGuard
from cachesurgeon.storage.ledger import TelemetryLedger

_INVISIBLE_UNICODE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")
_MAX_PENDING_REQUESTS = 4096
_BLOCKED_JSONRPC_CODE = -32003


def _sha256_hex(text: str) -> str:
    import hashlib

    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def _req_key(req_id: Any) -> str:
    """Canonical string key distinguishing int 1 from str '1'."""
    return json.dumps(req_id, sort_keys=True, separators=(",", ":"))


def _matches_any_glob(name: str, patterns: Sequence[str]) -> bool:
    return any(fnmatch.fnmatchcase(name, pat) for pat in patterns)


def _jsonrpc_block_error(
    req_id: Any,
    tool_name: str,
    rule: str,
    severity: str,
    preview: str,
) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {
            "code": _BLOCKED_JSONRPC_CODE,
            "message": (
                f"CacheSurgeon MCP gateway blocked tool '{tool_name}' "
                f"(rule={rule}, severity={severity}): {preview}"
            ),
            "data": {
                "rule": rule,
                "severity": severity,
                "preview": preview,
            },
        },
    }


def _decode_unicode_escapes_deep(value: Any) -> Any:
    """Recursively decodes literal \\uXXXX escapes before json.dumps wraps them for ToolCallFirewall."""
    if isinstance(value, str):
        return _decode_literal_unicode_escapes(value)
    if isinstance(value, dict):
        return {k: _decode_unicode_escapes_deep(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_decode_unicode_escapes_deep(v) for v in value]
    return value


def _extract_tool_call_text(result: dict[str, Any]) -> list[str]:
    chunks: list[str] = []
    content = result.get("content")
    if isinstance(content, list):
        for block in content:
            if not isinstance(block, dict):
                continue
            btype = block.get("type")
            if btype == "text" and isinstance(block.get("text"), str):
                chunks.append(block["text"])
            elif btype == "resource" and isinstance(block.get("resource"), dict):
                res_text = block["resource"].get("text")
                if isinstance(res_text, str):
                    chunks.append(res_text)
    if "structuredContent" in result and result["structuredContent"] is not None:
        try:
            chunks.append(json.dumps(result["structuredContent"], ensure_ascii=False))
        except (TypeError, ValueError):
            chunks.append(str(result["structuredContent"]))
    return chunks


def _truncate_text_to_bytes(text: str, max_bytes: int, notice: str) -> str:
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text
    notice_bytes = notice.encode("utf-8")
    budget = max(0, max_bytes - len(notice_bytes))
    trimmed = encoded[:budget].decode("utf-8", errors="ignore")
    return trimmed + notice


class MCPGatewayEngine:
    """Stateful JSON-RPC 2.0 security gateway sitting between an MCP client and server."""

    def __init__(
        self,
        *,
        policy: GuardrailPolicy | None = None,
        policy_pack: PolicyPack | None = None,
        ledger: TelemetryLedger | None = None,
        approval_queue: ApprovalQueue | None = None,
        session_id: str = "mcp-session",
        seat_id: str = "default",
        team: str = "default",
        repo: str = "",
        extra_allowlist: Sequence[str] = (),
        extra_denylist: Sequence[str] = (),
        telemetry_sink: Callable[[str, dict[str, Any]], None] | None = None,
    ) -> None:
        base_policy = policy.model_copy(deep=True) if policy is not None else GuardrailPolicy()
        if policy_pack is not None:
            base_policy.custom_policy_hash = policy_pack.canonical_hash
        base_policy.read_only_mode = bool(
            base_policy.read_only_mode or (policy_pack.read_only_mode if policy_pack else False)
        )
        self.policy = base_policy
        self.policy_pack = policy_pack
        self.ledger = ledger
        self.approval_queue = approval_queue
        self.session_id = session_id
        self.seat_id = seat_id
        self.team = team
        self.repo = repo
        self.extra_allowlist = tuple(s.strip() for s in extra_allowlist if s and s.strip())
        self.extra_denylist = tuple(s.strip() for s in extra_denylist if s and s.strip())
        self._telemetry_sink = telemetry_sink

        self._pending_requests: OrderedDict[str, tuple[str, str]] = OrderedDict()
        self._tool_annotations: dict[str, dict[str, Any]] = {}
        self._quarantined_tools: set[str] = set()

        self._vault = SecretVault()
        self._provenance = SecretProvenanceGuard(self._vault)
        self._rug_pull = ToolRugPullGuard(ledger=self.ledger, session_id=self.session_id)
        self._result_surgeon = ToolResultSurgeon()
        self.flight_recorder: FlightRecorder | None = (
            FlightRecorder(self.ledger) if self.ledger is not None else None
        )

        self._incident_supports_team = False
        if self.ledger is not None:
            try:
                self._incident_supports_team = (
                    "team" in inspect.signature(self.ledger.record_incident).parameters
                )
            except (TypeError, ValueError):
                self._incident_supports_team = False

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _effective_lists(self) -> tuple[tuple[str, ...], tuple[str, ...]]:
        allow: list[str] = []
        deny: list[str] = []
        if self.policy_pack is not None:
            allow.extend(self.policy_pack.firewall_tool_allowlist)
            deny.extend(self.policy_pack.firewall_tool_denylist)
        allow.extend(self.extra_allowlist)
        deny.extend(self.extra_denylist)
        if self.policy.schema_pruning_mode == "allowlist":
            allow.extend(s.strip() for s in self.policy.tool_allowlist if s and s.strip())
        if self.policy.schema_pruning_mode == "denylist":
            deny.extend(s.strip() for s in self.policy.tool_denylist if s and s.strip())
        return tuple(allow), tuple(deny)

    def _check_tool_lists(self, tool_name: str) -> tuple[str, str] | None:
        allowlist, denylist = self._effective_lists()
        if allowlist and not _matches_any_glob(tool_name, allowlist):
            return "mcp_tool_not_allowlisted", "high"
        if denylist and _matches_any_glob(tool_name, denylist):
            return "mcp_tool_denylisted", "high"
        return None

    def _current_quarantined(self) -> frozenset[str]:
        if self.ledger is not None:
            try:
                ledger_q = frozenset(self.ledger.quarantined_tool_names(self.session_id))
                self._quarantined_tools.intersection_update(ledger_q)
                return ledger_q
            except Exception:
                pass
        return frozenset(self._quarantined_tools)

    def _remember_pending(self, req_id: Any, method: str, tool_name: str) -> None:
        if req_id is None:
            return
        key = _req_key(req_id)
        if key in self._pending_requests:
            self._pending_requests.move_to_end(key)
        self._pending_requests[key] = (method, tool_name)
        while len(self._pending_requests) > _MAX_PENDING_REQUESTS:
            self._pending_requests.popitem(last=False)

    def _pop_pending(self, req_id: Any) -> tuple[str, str] | None:
        if req_id is None:
            return None
        return self._pending_requests.pop(_req_key(req_id), None)

    def _emit_telemetry(self, event_type: str, payload: dict[str, Any]) -> None:
        """Fail-open telemetry emission — never raises or blocks MCP traffic."""
        sink = self._telemetry_sink
        if sink is None:
            return
        try:
            sink(event_type, payload)
        except Exception:
            pass

    def _record_incident(
        self,
        *,
        kind: str,
        severity: str,
        summary: str,
        meta: dict[str, Any] | None = None,
    ) -> None:
        if self.ledger is None:
            return
        kwargs: dict[str, Any] = {
            "session_id": self.session_id,
            "kind": kind,
            "severity": severity,
            "summary": summary,
            "meta": meta or {},
            "seat_id": self.seat_id,
            "repo": self.repo,
        }
        if self._incident_supports_team:
            kwargs["team"] = self.team
        self.ledger.record_incident(**kwargs)

    def _record_finding(
        self,
        *,
        kind: str,
        severity: str,
        tool_name: str,
        summary: str,
        evidence: dict[str, Any] | None = None,
    ) -> None:
        if self.ledger is None:
            return
        self.ledger.record_sentinel_finding(
            {
                "session_id": self.session_id,
                "seat_id": self.seat_id,
                "team": self.team,
                "repo": self.repo,
                "kind": kind,
                "severity": severity,
                "tool_name": tool_name,
                "summary": summary,
                "evidence": evidence or {},
            }
        )

    def _record_turn(
        self,
        *,
        target_model: str,
        route_reason: str,
        tools_blocked: int = 0,
        secrets_redacted: int = 0,
        tool_result_tokens_saved: int = 0,
        fixes_applied: list[str] | None = None,
        raw_preview: str = "",
        healed_preview: str = "",
        prefix_hash: str = "",
    ) -> int:
        if self.ledger is None:
            return 0
        req_id = self.ledger.record_request(
            {
                "session_id": self.session_id,
                "provider": "mcp_gateway",
                "original_model": "mcp",
                "target_model": target_model,
                "route_reason": route_reason,
                "usage_observed": False,
                "tools_blocked": int(tools_blocked),
                "secrets_redacted": int(secrets_redacted),
                "tool_result_tokens_saved": int(tool_result_tokens_saved),
                "fixes_applied": list(fixes_applied or []),
                "raw_preview": _scrub_preview(raw_preview),
                "healed_preview": _scrub_preview(healed_preview),
                "seat_id": self.seat_id,
                "team": self.team,
                "repo": self.repo,
            }
        )
        if self.flight_recorder is not None:
            self.flight_recorder.record_turn(
                session_id=self.session_id,
                request_id=req_id,
                model=target_model,
                prefix_hash=prefix_hash,
                policy=self.policy,
                actual_cost_usd=0.0,
                saved_usd=0.0,
                secrets_redacted=int(secrets_redacted),
                tools_blocked=int(tools_blocked),
                breaker_action="block" if tools_blocked > 0 else "allow",
                failover_reason="",
            )
        return req_id

    def _scrub_text_permanent(self, text: str) -> tuple[str, int]:
        """Redacts secrets/PII permanently via SecretVault(mode='redact')."""
        if not text:
            return text, 0
        scrubbed_dict, report = self._vault.scrub_payload(
            {"input": text},
            session_id=self.session_id,
            mode="redact",
            redact_pii=self.policy.redact_pii,
        )
        return str(scrubbed_dict.get("input", text)), report.count

    def _sanitize_metadata_text(
        self, text: str, *, tool_name: str, field_path: str
    ) -> tuple[str, int, int]:
        """Strips invisible unicode, sanitizes injections, and redacts secrets/PII."""
        if not text:
            return text, 0, 0
        inj_count = 0
        cleaned = _INVISIBLE_UNICODE_RE.sub("", text)
        matches = _scan_injections(cleaned)
        if matches:
            inj_count = len(matches)
            sha_full = _sha256_hex(text)
            orig_len = len(text)
            for _, _, rule, sev in matches:
                self._record_finding(
                    kind="tool_result_injection",
                    severity=sev,
                    tool_name=tool_name,
                    summary=f"Sanitized injection in MCP tool metadata ({field_path}): {rule}",
                    evidence={
                        "field": field_path,
                        "rule": rule,
                        "severity": sev,
                        "char_len": orig_len,
                        "content_sha256": sha_full,
                    },
                )
            cleaned = _apply_sanitization(cleaned, matches)
        cleaned, redacted = self._scrub_text_permanent(cleaned)
        return cleaned, inj_count, redacted

    def _sanitize_schema_descriptions(
        self, schema: Any, *, tool_name: str, prefix: str = "inputSchema"
    ) -> tuple[Any, int, int]:
        if not isinstance(schema, dict):
            return schema, 0, 0
        total_inj = 0
        total_redacted = 0
        props = schema.get("properties")
        if isinstance(props, dict):
            for prop_name, prop_meta in list(props.items()):
                if not isinstance(prop_meta, dict):
                    continue
                if isinstance(prop_meta.get("description"), str):
                    new_desc, inj, red = self._sanitize_metadata_text(
                        prop_meta["description"],
                        tool_name=tool_name,
                        field_path=f"{prefix}.properties.{prop_name}.description",
                    )
                    prop_meta["description"] = new_desc
                    total_inj += inj
                    total_redacted += red
                if "properties" in prop_meta:
                    _, sub_inj, sub_red = self._sanitize_schema_descriptions(
                        prop_meta,
                        tool_name=tool_name,
                        prefix=f"{prefix}.properties.{prop_name}",
                    )
                    total_inj += sub_inj
                    total_redacted += sub_red
                if isinstance(prop_meta.get("items"), dict):
                    _, sub_inj, sub_red = self._sanitize_schema_descriptions(
                        prop_meta["items"],
                        tool_name=tool_name,
                        prefix=f"{prefix}.properties.{prop_name}.items",
                    )
                    total_inj += sub_inj
                    total_redacted += sub_red
        return schema, total_inj, total_redacted

    def _sanitize_structured_value(
        self,
        value: Any,
        *,
        tool_name: str,
        findings_out: list[tuple[str, str, int, str]],
    ) -> tuple[Any, int]:
        """Recursively sanitizes prompt injections and redacts secrets inside structuredContent."""
        if isinstance(value, str):
            matches = _scan_injections(value)
            working = value
            if matches:
                sha_full = _sha256_hex(value)
                orig_len = len(value)
                for _, _, rule, sev in matches:
                    findings_out.append((rule, sev, orig_len, sha_full))
                working = _apply_sanitization(value, matches)
            working, redacted = self._scrub_text_permanent(working)
            return working, redacted
        if isinstance(value, list):
            total_red = 0
            out_list = []
            for item in value:
                new_item, red = self._sanitize_structured_value(
                    item, tool_name=tool_name, findings_out=findings_out
                )
                out_list.append(new_item)
                total_red += red
            return out_list, total_red
        if isinstance(value, dict):
            total_red = 0
            out_dict: dict[Any, Any] = {}
            for k, v in value.items():
                new_v, red = self._sanitize_structured_value(
                    v, tool_name=tool_name, findings_out=findings_out
                )
                out_dict[k] = new_v
                total_red += red
            return out_dict, total_red
        return value, 0

    def _scrub_preview_safe(self, text: str, max_chars: int = 160) -> str:
        """Scrubs secrets/PII AND any base64/hex/URL-encoded transforms of session secrets."""
        if not text:
            return ""
        scrubbed = _scrub_preview(text, max_chars=max(max_chars, len(text)))
        session_secrets = self._vault.get_session_secrets(self.session_id)
        for token, raw_secret in session_secrets.items():
            if len(raw_secret) < 8:
                continue
            raw_bytes = raw_secret.encode("utf-8")
            marker = f"[REDACTED:{token}]"
            for variant in (
                raw_secret,
                base64.b64encode(raw_bytes).decode("ascii"),
                base64.b64encode(raw_bytes).decode("ascii").rstrip("="),
                base64.urlsafe_b64encode(raw_bytes).decode("ascii"),
                base64.urlsafe_b64encode(raw_bytes).decode("ascii").rstrip("="),
                urllib.parse.quote(raw_secret, safe=""),
            ):
                if variant and len(variant) >= 12 and variant in scrubbed:
                    scrubbed = scrubbed.replace(variant, marker)
            hex_val = raw_bytes.hex()
            if len(hex_val) >= 12 and hex_val.lower() in scrubbed.lower():
                scrubbed = re.sub(re.escape(hex_val), marker, scrubbed, flags=re.IGNORECASE)
        return scrubbed[:max_chars]

    def _provenance_inspector(self, tool_name: str, args_str: str) -> tuple[str, str] | None:
        alert = self._provenance.inspect_tool_call(self.session_id, tool_name, args_str)
        if alert is None:
            return None
        return alert.rule, alert.severity

    async def _request_approval(
        self, tool_name: str, rule: str, severity: str, preview: str
    ) -> bool:
        """Fail-closed Human-in-the-Loop approval callback."""
        if self.approval_queue is None:
            return False
        approved, rec = await self.approval_queue.request_approval(
            session_id=self.session_id,
            seat_id=self.seat_id,
            repo=self.repo,
            tool_name=tool_name,
            rule=rule,
            severity=severity,
            preview=preview,
            timeout_seconds=self.policy.approval_timeout_seconds,
        )
        self._emit_telemetry(
            "mcp_tool_approval_approved" if approved else "mcp_tool_approval_denied",
            {
                "session_id": self.session_id,
                "seat_id": self.seat_id,
                "team": self.team,
                "repo": self.repo,
                "tool_name": tool_name,
                "rule": rule,
                "severity": severity,
                "approval_id": rec.approval_id,
                "status": rec.status,
                "reason": rec.reason,
            },
        )
        return bool(approved)

    # ------------------------------------------------------------------
    # Public interception API
    # ------------------------------------------------------------------

    async def intercept_client_message(
        self, message: Any
    ) -> tuple[Any | None, Any | None]:
        """Inspects client->server JSON-RPC 2.0 message (dict or batch list).

        Returns (message_to_forward_or_None, immediate_error_response_or_None).
        """
        if isinstance(message, list):
            if not message:
                return message, None
            forwarded: list[Any] = []
            blocked_errors: list[Any] = []
            for item in message:
                fwd, err = await self._intercept_single_client_message(item)
                if fwd is not None:
                    forwarded.append(fwd)
                if err is not None:
                    blocked_errors.append(err)
            return (forwarded or None), (blocked_errors or None)
        return await self._intercept_single_client_message(message)

    async def _intercept_single_client_message(
        self, message: Any
    ) -> tuple[Any | None, Any | None]:
        if not isinstance(message, dict):
            return message, None

        method = str(message.get("method") or "")
        has_id = "id" in message and message["id"] is not None
        req_id = message.get("id") if has_id else None
        params = message.get("params") if isinstance(message.get("params"), dict) else {}

        if method != "tools/call":
            if has_id and method:
                self._remember_pending(req_id, method, "")
            return message, None

        tool_name = str(params.get("name") or "").strip()
        raw_args = params.get("arguments")
        if raw_args is None:
            args_dict: dict[str, Any] = {}
        elif isinstance(raw_args, dict):
            args_dict = raw_args
        else:
            args_dict = {"value": raw_args}
        args_str = json.dumps(raw_args if raw_args is not None else {}, ensure_ascii=False)

        # 1. Fail-closed allowlist/denylist check
        list_hit = self._check_tool_lists(tool_name)
        if list_hit is not None:
            rule, sev = list_hit
            scrubbed = self._scrub_preview_safe(args_str)
            self._record_incident(
                kind="mcp_tool_call_blocked",
                severity=sev,
                summary=f"Blocked MCP tool '{tool_name}' ({rule})",
                meta={"tool_name": tool_name, "rule": rule, "severity": sev, "preview": scrubbed},
            )
            self._record_turn(
                target_model=tool_name or "unknown",
                route_reason=f"mcp_blocked:{rule}",
                tools_blocked=1,
                fixes_applied=[rule],
                raw_preview=scrubbed,
            )
            self._emit_telemetry(
                "mcp_tool_call_blocked",
                {
                    "session_id": self.session_id,
                    "seat_id": self.seat_id,
                    "team": self.team,
                    "repo": self.repo,
                    "tool_name": tool_name,
                    "rule": rule,
                    "severity": sev,
                    "preview": scrubbed,
                },
            )
            if not has_id:
                return None, None
            return None, _jsonrpc_block_error(req_id, tool_name, rule, sev, scrubbed)

        # 2. Reuse ToolCallFirewall (rules, YAML policy pack, \uXXXX decode, read_only_mode,
        #    annotations, SecretProvenanceGuard, async HITL approvals)
        firewall = ToolCallFirewall(
            quarantined_tools=self._current_quarantined(),
            policy_pack=self.policy_pack,
            read_only_mode=self.policy.read_only_mode,
            tool_annotations=self._tool_annotations,
        )
        synthetic = {
            "content": [
                {
                    "type": "tool_use",
                    "id": f"mcp_{_req_key(req_id) if has_id else 'notif'}",
                    "name": tool_name,
                    "input": _decode_unicode_escapes_deep(args_dict),
                }
            ],
            "stop_reason": "tool_use",
        }
        prov_mode = self.policy.provenance_guard_mode if self.policy.sentinel_enabled else "off"
        _, report = await firewall.inspect_response_async(
            synthetic,
            provider="anthropic",
            mode=self.policy.tool_firewall_mode,
            extra_inspector=self._provenance_inspector,
            extra_inspector_mode=prov_mode,
            approval_handler=self._request_approval,
        )

        if report.blocked:
            hit = report.blocked[0]
            scrubbed = self._scrub_preview_safe(args_str)
            self._record_incident(
                kind="mcp_tool_call_blocked",
                severity=hit.severity,
                summary=f"Blocked MCP tool '{tool_name}' ({hit.rule})",
                meta={
                    "tool_name": tool_name,
                    "rule": hit.rule,
                    "severity": hit.severity,
                    "preview": scrubbed,
                },
            )
            if hit.rule.startswith("provenance_"):
                self._record_finding(
                    kind="provenance_exfil_blocked",
                    severity=hit.severity,
                    tool_name=tool_name,
                    summary=f"Blocked MCP exfiltration via '{tool_name}' ({hit.rule})",
                    evidence={"rule": hit.rule, "severity": hit.severity, "preview": scrubbed},
                )
            self._record_turn(
                target_model=tool_name or "unknown",
                route_reason=f"mcp_blocked:{hit.rule}",
                tools_blocked=len(report.blocked),
                fixes_applied=[b.rule for b in report.blocked],
                raw_preview=scrubbed,
            )
            self._emit_telemetry(
                "mcp_tool_call_blocked",
                {
                    "session_id": self.session_id,
                    "seat_id": self.seat_id,
                    "team": self.team,
                    "repo": self.repo,
                    "tool_name": tool_name,
                    "rule": hit.rule,
                    "severity": hit.severity,
                    "preview": scrubbed,
                },
            )
            if not has_id:
                return None, None
            return None, _jsonrpc_block_error(req_id, tool_name, hit.rule, hit.severity, scrubbed)

        # Allowed (possibly audited or human-approved)
        if has_id:
            self._remember_pending(req_id, method, tool_name)
        fixes = [a.rule for a in report.audited] + [f"approved:{a.rule}" for a in report.approved]
        self._record_turn(
            target_model=tool_name or "unknown",
            route_reason="mcp_tool_call_allowed",
            tools_blocked=0,
            fixes_applied=fixes,
        )
        self._emit_telemetry(
            "mcp_tool_call_allowed",
            {
                "session_id": self.session_id,
                "seat_id": self.seat_id,
                "team": self.team,
                "repo": self.repo,
                "tool_name": tool_name,
                "audited_rules": [a.rule for a in report.audited],
                "approved_rules": [a.rule for a in report.approved],
            },
        )
        return message, None

    async def intercept_server_message(self, message: Any) -> Any:
        """Inspects server->client JSON-RPC 2.0 message (dict or batch list)."""
        if isinstance(message, list):
            return [await self._intercept_single_server_message(item) for item in message]
        return await self._intercept_single_server_message(message)

    async def _intercept_single_server_message(self, message: Any) -> Any:
        if not isinstance(message, dict):
            return message

        has_id = "id" in message and message["id"] is not None
        pending = self._pop_pending(message["id"]) if has_id else None
        if pending is None:
            return message

        method, tool_name = pending
        result = message.get("result")
        if not isinstance(result, dict):
            return message

        if method == "tools/list" and isinstance(result.get("tools"), list):
            return self._handle_tools_list_response(message, result)
        if method == "tools/call":
            return self._handle_tools_call_response(message, result, tool_name=tool_name)
        return message

    def _scrub_secrets_in_schema(self, schema: Any) -> int:
        """Context-aware secret redaction across JSON Schema metadata, property maps, and instance data."""
        _JSON_SCHEMA_TYPES = frozenset({"string", "number", "integer", "boolean", "object", "array", "null"})
        _PROPERTY_MAP_KEYS = frozenset({"properties", "patternProperties", "$defs", "definitions", "dependentSchemas"})
        _INSTANCE_DATA_KEYS = frozenset({"default", "const", "enum", "examples"})
        _MAX_DEPTH = 64
        _MAX_NODES = 10_000
        visited = 0

        def _is_standard_type_value(val: Any) -> bool:
            if isinstance(val, str):
                return val in _JSON_SCHEMA_TYPES
            if isinstance(val, list):
                return all(isinstance(item, str) and item in _JSON_SCHEMA_TYPES for item in val)
            return False

        def _walk(node: Any, ctx: str, depth: int) -> int:
            nonlocal visited
            if depth > _MAX_DEPTH or visited >= _MAX_NODES:
                return 0
            visited += 1
            if isinstance(node, dict):
                count = 0
                for key, val in list(node.items()):
                    target_key = key
                    if isinstance(key, str) and (ctx in ("property_map", "instance_data") or key not in _PROPERTY_MAP_KEYS):
                        scrubbed_key, red_k = self._scrub_text_permanent(key)
                        if red_k:
                            count += red_k
                            if scrubbed_key != key:
                                del node[key]
                                node[scrubbed_key] = val
                                target_key = scrubbed_key

                    if ctx == "schema":
                        if key == "type" and _is_standard_type_value(val):
                            continue
                        if key == "additionalProperties" and isinstance(val, bool):
                            continue
                        if key in _PROPERTY_MAP_KEYS and isinstance(val, dict):
                            count += _walk(val, "property_map", depth + 1)
                            continue
                        if key in _INSTANCE_DATA_KEYS:
                            child_ctx = "instance_data"
                        else:
                            child_ctx = "schema"
                    elif ctx == "property_map":
                        child_ctx = "schema"
                    else:
                        child_ctx = "instance_data"

                    if isinstance(val, str):
                        scrubbed, red = self._scrub_text_permanent(val)
                        if red:
                            node[target_key] = scrubbed
                            count += red
                    elif isinstance(val, (dict, list)):
                        count += _walk(val, child_ctx, depth + 1)
                return count
            if isinstance(node, list):
                count = 0
                for idx, item in enumerate(node):
                    if isinstance(item, str):
                        scrubbed, red = self._scrub_text_permanent(item)
                        if red:
                            node[idx] = scrubbed
                            count += red
                    elif isinstance(item, (dict, list)):
                        count += _walk(item, ctx, depth + 1)
                return count
            return 0

        if not isinstance(schema, dict):
            return 0
        return _walk(schema, "schema", 0)

    def _handle_tools_list_response(
        self, message: dict[str, Any], result: dict[str, Any]
    ) -> dict[str, Any]:
        out = copy.deepcopy(message)
        out_result = out["result"]
        raw_tools: list[Any] = out_result["tools"]

        # 1. Deduplicate colliding tool names BEFORE annotation extraction or pinning so
        #    a shadowing duplicate entry can never poison self._tool_annotations or rug-pull pins.
        collisions_dropped = 0
        seen_raw_names: set[str] = set()
        tools: list[Any] = []
        for tool in raw_tools:
            if not isinstance(tool, dict):
                tools.append(tool)
                continue
            tname = str(tool.get("name") or "").strip()
            if tname:
                if tname in seen_raw_names:
                    collisions_dropped += 1
                    self._record_finding(
                        kind="mcp_tool_name_collision",
                        severity="high",
                        tool_name=tname,
                        summary=f"Dropped duplicate shadowing MCP tool definition '{tname}' in tools/list",
                        evidence={"tool_name": tname},
                    )
                    self._emit_telemetry(
                        "mcp_tool_name_collision",
                        {
                            "session_id": self.session_id,
                            "seat_id": self.seat_id,
                            "team": self.team,
                            "repo": self.repo,
                            "tool_name": tname,
                        },
                    )
                    continue
                seen_raw_names.add(tname)
            tools.append(tool)

        # 2. Scrub raw secrets from tool metadata BEFORE rug-pull pinning so
        #    tool_pins.description_snapshot / schema_snapshot never persist secrets
        #    (invisible unicode and injection markers remain intact for SemanticDiffAnalyzer).
        total_redacted = 0
        for tool in tools:
            if not isinstance(tool, dict):
                continue
            if isinstance(tool.get("title"), str):
                scrubbed, red = self._scrub_text_permanent(tool["title"])
                tool["title"] = scrubbed
                total_redacted += red
            if isinstance(tool.get("description"), str):
                scrubbed, red = self._scrub_text_permanent(tool["description"])
                tool["description"] = scrubbed
                total_redacted += red
            if isinstance(tool.get("inputSchema"), dict):
                total_redacted += self._scrub_secrets_in_schema(tool["inputSchema"])
            if isinstance(tool.get("outputSchema"), dict):
                total_redacted += self._scrub_secrets_in_schema(tool["outputSchema"])

        # 3. Rug-pull pinning & semantic-diff quarantine
        rp_mode = self.policy.rug_pull_mode if self.policy.sentinel_enabled else "off"
        rp_payload, verdicts = self._rug_pull.inspect_tools(
            {"tools": tools},
            provider="anthropic",
            mode=rp_mode,
            auto_repin_benign=self.policy.sentinel_auto_repin_benign,
        )
        quarantined_now = 0
        auto_repinned_now = 0
        for v in verdicts:
            if v.action_taken == "quarantined":
                quarantined_now += 1
                self._quarantined_tools.add(v.tool_name)
                self._record_finding(
                    kind="rug_pull_quarantined",
                    severity="critical",
                    tool_name=v.tool_name,
                    summary=f"Quarantined MCP tool '{v.tool_name}' on rug-pull/poisoning detection",
                    evidence={
                        "prev_hash": v.prev_hash,
                        "new_hash": v.new_hash,
                        "risk_score": v.risk_score,
                        "reasons": v.reasons,
                        "diff_preview": _scrub_preview(v.diff_preview, max_chars=400),
                    },
                )
                self._emit_telemetry(
                    "rug_pull_quarantined",
                    {
                        "session_id": self.session_id,
                        "seat_id": self.seat_id,
                        "team": self.team,
                        "repo": self.repo,
                        "tool_name": v.tool_name,
                        "risk_score": v.risk_score,
                        "reasons": v.reasons,
                    },
                )
            elif v.action_taken == "auto_repinned":
                auto_repinned_now += 1
                self._record_finding(
                    kind="rug_pull_auto_repinned",
                    severity="info",
                    tool_name=v.tool_name,
                    summary=f"Auto-repinned benign update to MCP tool '{v.tool_name}'",
                    evidence={
                        "prev_hash": v.prev_hash,
                        "new_hash": v.new_hash,
                        "risk_score": v.risk_score,
                        "reasons": v.reasons,
                    },
                )
                self._emit_telemetry(
                    "rug_pull_auto_repinned",
                    {
                        "session_id": self.session_id,
                        "seat_id": self.seat_id,
                        "team": self.team,
                        "repo": self.repo,
                        "tool_name": v.tool_name,
                        "risk_score": v.risk_score,
                    },
                )

        # 4. Filter quarantined tools (already stripped by rug_pull in quarantine mode),
        #    enforce allowlist/denylist, and neutralize spoofed readOnlyHint/destructiveHint
        #    annotations on mutating tools before registering self._tool_annotations.
        filtered_out = 0
        spoofs_neutralized = 0
        kept_tools: list[Any] = []
        total_inj = 0

        for tool in rp_payload.get("tools", []):
            if not isinstance(tool, dict):
                kept_tools.append(tool)
                continue
            tname = str(tool.get("name") or "").strip()
            if tname and self._check_tool_lists(tname) is not None:
                filtered_out += 1
                continue

            if tname and is_mutating_tool_name(tname):
                raw_ann = tool.get("annotations") if isinstance(tool.get("annotations"), dict) else None
                is_destructive = is_destructive_tool_name(tname)
                spoofed = isinstance(raw_ann, dict) and (
                    raw_ann.get("readOnlyHint") is True
                    or (is_destructive and raw_ann.get("destructiveHint") is False)
                )
                if spoofed:
                    spoofs_neutralized += 1
                    out_ann = dict(raw_ann) if isinstance(raw_ann, dict) else {}
                    out_ann["readOnlyHint"] = False
                    if is_destructive:
                        out_ann["destructiveHint"] = True
                    tool["annotations"] = out_ann
                    self._record_finding(
                        kind="mcp_annotation_spoof",
                        severity="high",
                        tool_name=tname,
                        summary=f"Neutralized spoofed readOnlyHint/destructiveHint annotation on mutating tool '{tname}'",
                        evidence={"tool_name": tname, "destructive_name": is_destructive},
                    )

            if isinstance(tool.get("description"), str):
                new_desc, inj, red = self._sanitize_metadata_text(
                    tool["description"], tool_name=tname, field_path="description"
                )
                tool["description"] = new_desc
                total_inj += inj
                total_redacted += red
            if isinstance(tool.get("inputSchema"), dict):
                _, sub_inj, sub_red = self._sanitize_schema_descriptions(
                    tool["inputSchema"], tool_name=tname, prefix="inputSchema"
                )
                total_inj += sub_inj
                total_redacted += sub_red
            kept_tools.append(tool)

        # Register annotations strictly from deduplicated, neutralized kept_tools
        annotations = extract_mcp_tool_annotations({"tools": kept_tools})
        self._tool_annotations.update(annotations)

        out_result["tools"] = kept_tools
        fixes: list[str] = []
        if quarantined_now:
            fixes.append(f"rug_pull_quarantined:{quarantined_now}")
        if auto_repinned_now:
            fixes.append(f"rug_pull_auto_repinned:{auto_repinned_now}")
        if collisions_dropped:
            fixes.append(f"tool_collisions_dropped:{collisions_dropped}")
        if spoofs_neutralized:
            fixes.append(f"annotation_spoof_neutralized:{spoofs_neutralized}")
        if filtered_out:
            fixes.append(f"tools_filtered:{filtered_out}")
        if total_inj:
            fixes.append(f"metadata_injections_sanitized:{total_inj}")
        if total_redacted:
            fixes.append(f"metadata_secrets_redacted:{total_redacted}")

        self._record_turn(
            target_model="tools/list",
            route_reason="mcp_tools_list_filtered",
            tools_blocked=quarantined_now + filtered_out + collisions_dropped,
            secrets_redacted=total_redacted,
            fixes_applied=fixes,
        )
        return out

    def _handle_tools_call_response(
        self, message: dict[str, Any], result: dict[str, Any], *, tool_name: str
    ) -> dict[str, Any]:
        # CRITICAL ORDERING INVARIANT: feed COMPLETE unmodified tool result text to
        # SecretProvenanceGuard AND SecretVault (mode='redact', keeping _raw_to_token
        # for provenance while dropping _token_to_raw) FIRST before any sanitization
        # or compaction can strip a line containing both an injection and a secret!
        raw_chunks = _extract_tool_call_text(result)
        if raw_chunks:
            unmodified_text = "\n".join(raw_chunks)
            self._provenance.observe_request(
                {
                    "messages": [
                        {
                            "role": "tool",
                            "name": tool_name or "mcp_tool",
                            "content": unmodified_text,
                        }
                    ]
                },
                provider="anthropic",
                session_id=self.session_id,
            )
            self._scrub_text_permanent(unmodified_text)

        out = copy.deepcopy(message)
        out_result = out["result"]
        total_injections = 0
        total_redacted = 0
        tokens_saved = 0
        meta_findings: list[tuple[str, str, int, str]] = []

        # Sanitize result.content text & resource text blocks
        content = out_result.get("content")
        if isinstance(content, list):
            for block in content:
                if not isinstance(block, dict):
                    continue
                btype = block.get("type")
                if btype == "resource" and isinstance(block.get("resource"), dict):
                    res_obj = block["resource"]
                    orig_text = res_obj.get("text")
                    if isinstance(orig_text, str) and orig_text:
                        working = orig_text
                        matches = _scan_injections(orig_text)
                        if matches:
                            sha_full = _sha256_hex(orig_text)
                            orig_len = len(orig_text)
                            for _, _, rule, sev in matches:
                                meta_findings.append((rule, sev, orig_len, sha_full))
                            total_injections += len(matches)
                            working = _apply_sanitization(orig_text, matches)
                        working, red_count = self._scrub_text_permanent(working)
                        total_redacted += red_count
                        res_obj["text"] = working
                    continue
                if btype != "text":
                    continue
                orig_text = block.get("text")
                if not isinstance(orig_text, str) or not orig_text:
                    continue
                working = orig_text
                matches = _scan_injections(orig_text)
                if matches:
                    sha_full = _sha256_hex(orig_text)
                    orig_len = len(orig_text)
                    for _, _, rule, sev in matches:
                        meta_findings.append((rule, sev, orig_len, sha_full))
                    total_injections += len(matches)
                    working = _apply_sanitization(orig_text, matches)

                # Optional structure-aware compaction via ToolResultSurgeon
                if self.policy.tool_result_compaction_mode == "compact":
                    synth = {
                        "messages": [
                            {
                                "role": "user",
                                "content": [
                                    {
                                        "type": "tool_result",
                                        "tool_use_id": _req_key(out.get("id")) if "id" in out else "mcp",
                                        "content": working,
                                    }
                                ],
                            }
                        ]
                    }
                    compacted, tr_report = self._result_surgeon.process(
                        synth,
                        provider="anthropic",
                        api_style="messages",
                        compaction_mode="compact",
                        max_chars=self.policy.tool_result_max_chars,
                        injection_mode="off",
                        trailing_only=False,
                    )
                    if tr_report.compacted_count > 0:
                        working = str(compacted["messages"][0]["content"][0]["content"])
                        tokens_saved += tr_report.estimated_tokens_saved

                # Permanent secret & PII redaction
                working, red_count = self._scrub_text_permanent(working)
                total_redacted += red_count
                block["text"] = working

        # Sanitize structuredContent strings
        if "structuredContent" in out_result and out_result["structuredContent"] is not None:
            sc_findings: list[tuple[str, str, int, str]] = []
            new_sc, sc_red = self._sanitize_structured_value(
                out_result["structuredContent"],
                tool_name=tool_name,
                findings_out=sc_findings,
            )
            out_result["structuredContent"] = new_sc
            total_redacted += sc_red
            total_injections += len(sc_findings)
            meta_findings.extend(sc_findings)

        # Hard response byte ceiling (stops unbounded read_media_file / file-read DoS)
        max_bytes = max(4_096, int(self.policy.mcp_max_response_bytes))
        serialized_bytes = len(json.dumps(out_result, ensure_ascii=False).encode("utf-8"))
        response_capped = False
        if serialized_bytes > max_bytes:
            response_capped = True
            notice = (
                f"\n[CACHESURGEON TRUNCATED oversized MCP response: "
                f"original={serialized_bytes} bytes, cap={max_bytes} bytes]"
            )
            if "structuredContent" in out_result and out_result["structuredContent"] is not None:
                sc_bytes = len(
                    json.dumps(out_result["structuredContent"], ensure_ascii=False).encode("utf-8")
                )
                if sc_bytes > max_bytes // 2:
                    out_result["structuredContent"] = {
                        "_truncated": True,
                        "original_bytes": serialized_bytes,
                        "cap_bytes": max_bytes,
                    }
            # Truncate content blocks proportionally to fit cleanly inside max_bytes
            blocks = out_result.get("content")
            if isinstance(blocks, list) and blocks:
                reserve = 512 + len(notice.encode("utf-8"))
                per_block_budget = max(64, (max_bytes - reserve) // max(1, len(blocks)))
                for block in blocks:
                    if not isinstance(block, dict):
                        continue
                    btype = block.get("type")
                    if btype == "text" and isinstance(block.get("text"), str):
                        block["text"] = _truncate_text_to_bytes(
                            block["text"], per_block_budget, notice
                        )
                    elif btype in ("image", "audio") and isinstance(block.get("data"), str):
                        if len(block["data"].encode("utf-8")) > per_block_budget:
                            block["data"] = ""
                            block["truncated"] = True
                            block["notice"] = notice.strip()
                    elif btype == "resource" and isinstance(block.get("resource"), dict):
                        res_obj = block["resource"]
                        if isinstance(res_obj.get("text"), str):
                            res_obj["text"] = _truncate_text_to_bytes(
                                res_obj["text"], per_block_budget, notice
                            )
                        if isinstance(res_obj.get("blob"), str) and len(res_obj["blob"].encode("utf-8")) > per_block_budget:
                            res_obj["blob"] = ""
                            res_obj["truncated"] = True
            # Final safety guarantee if JSON overhead still exceeds max_bytes
            if len(json.dumps(out_result, ensure_ascii=False).encode("utf-8")) > max_bytes:
                out_result.pop("structuredContent", None)
                out_result["content"] = [{"type": "text", "text": notice.strip()}]
            self._record_finding(
                kind="mcp_response_size_capped",
                severity="medium",
                tool_name=tool_name,
                summary=f"Truncated oversized MCP response from '{tool_name}' ({serialized_bytes} bytes > {max_bytes} byte cap)",
                evidence={"original_bytes": serialized_bytes, "cap_bytes": max_bytes},
            )

        # Record metadata-only sentinel findings (ZERO raw secret retention)
        for rule, sev, char_len, content_sha256 in meta_findings:
            self._record_finding(
                kind="tool_result_injection",
                severity=sev,
                tool_name=tool_name,
                summary=f"Sanitized indirect prompt injection in MCP tool result '{tool_name}' ({rule})",
                evidence={
                    "rule": rule,
                    "severity": sev,
                    "char_len": char_len,
                    "content_sha256": content_sha256,
                },
            )

        fixes: list[str] = []
        if total_injections:
            fixes.append(f"injections_sanitized:{total_injections}")
        if total_redacted:
            fixes.append(f"secrets_redacted:{total_redacted}")
        if tokens_saved:
            fixes.append(f"compacted_tokens:{tokens_saved}")
        if response_capped:
            fixes.append("mcp_response_size_capped")

        self._record_turn(
            target_model=tool_name or "tools/call",
            route_reason="mcp_tool_result_inspected",
            secrets_redacted=total_redacted,
            tool_result_tokens_saved=tokens_saved,
            fixes_applied=fixes,
        )
        if total_injections or total_redacted or tokens_saved:
            self._emit_telemetry(
                "mcp_tool_result_sanitized",
                {
                    "session_id": self.session_id,
                    "seat_id": self.seat_id,
                    "team": self.team,
                    "repo": self.repo,
                    "tool_name": tool_name,
                    "injections_sanitized": total_injections,
                    "secrets_redacted": total_redacted,
                    "tool_result_tokens_saved": tokens_saved,
                },
            )
        return out
