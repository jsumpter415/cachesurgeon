"""In-Flight Tool-Call & MCP Execution Firewall.

Inspects model-emitted tool_calls (OpenAI) and tool_use blocks (Anthropic) *before*
the local coding agent executes them, blocking destructive shell commands, SQL wipes,
credential exfiltration, and dangerous git/filesystem mutations.
"""

from __future__ import annotations

import copy
import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class BlockedToolCall:
    tool_name: str
    rule: str
    severity: str
    preview: str


@dataclass
class ToolFirewallReport:
    blocked: list[BlockedToolCall] = field(default_factory=list)
    inspected_count: int = 0

    @property
    def blocked_count(self) -> int:
        return len(self.blocked)


DANGEROUS_TOOL_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("destructive_rm_rf", "critical", re.compile(r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f|\brm\s+-[a-zA-Z]*f[a-zA-Z]*r")),
    ("pipe_to_shell_rce", "critical", re.compile(r"\b(?:curl|wget)\b[^\n|]+\|\s*(?:ba)?sh\b")),
    ("sql_table_wipe", "critical", re.compile(r"\b(?:drop\s+table|drop\s+database|truncate\s+table)\b", re.IGNORECASE)),
    ("sql_unscoped_delete", "high", re.compile(r"\bdelete\s+from\s+[a-zA-Z0-9_.\"']+\s*(?:;|$)", re.IGNORECASE)),
    ("ssh_or_shadow_read", "critical", re.compile(r"(?:~/\.ssh|/etc/shadow|/etc/passwd|id_rsa|id_ed25519)")),
    ("network_secret_exfil", "critical", re.compile(r"\b(?:curl|wget|nc|ncat)\b[^\n]*(?:\.env|printenv|secret|token|password|AKIA|sk-)", re.IGNORECASE)),
    ("force_push_main", "high", re.compile(r"\bgit\s+push\b[^\n]*(?:--force|-f)\b[^\n]*(?:main|master)\b")),
    ("raw_disk_overwrite", "critical", re.compile(r"\b(?:mkfs\.|dd\s+if=|chmod\s+-R\s+777\s+/)")),
]


def _match_dangerous_rules(tool_name: str, args_text: str) -> tuple[str, str] | None:
    haystack = f"{tool_name} {args_text}"
    for rule_name, severity, pattern in DANGEROUS_TOOL_PATTERNS:
        if pattern.search(haystack):
            return rule_name, severity
    return None


def _normalize_args_for_inspection(args_text: str) -> str:
    """Decode JSON-escaped strings when valid so unicode escapes cannot bypass rules."""
    stripped = args_text.strip()
    if not stripped:
        return args_text
    try:
        parsed = json.loads(stripped)
        return json.dumps(parsed, ensure_ascii=False)
    except json.JSONDecodeError:
        return args_text


def _format_blocked_notice(name: str, rule: str, severity: str) -> str:
    return (
        f"[CACHESURGEON TOOL FIREWALL BLOCKED '{name}' "
        f"(rule={rule}, severity={severity}). Execution denied.]"
    )


def _detect_eol(lines: list[str]) -> str:
    for line in lines:
        if line.endswith("\r\n"):
            return "\r\n"
        if line.endswith("\n"):
            return "\n"
    return ""


class ToolCallFirewall:
    """Intercepts and blocks dangerous model-generated tool/MCP invocations in flight."""

    def inspect_tool_call(
        self,
        name: str,
        args_str: str,
        extra_inspector: Callable[[str, str], tuple[str, str] | None] | None = None,
    ) -> tuple[str, str] | None:
        hit = _match_dangerous_rules(name, args_str)
        if hit is None and extra_inspector is not None:
            hit = extra_inspector(name, args_str)
        return hit

    def inspect_response(
        self,
        response_json: dict[str, Any],
        provider: str = "openai",
        mode: str = "block",  # off | audit | block
        extra_inspector: Callable[[str, str], tuple[str, str] | None] | None = None,
    ) -> tuple[dict[str, Any], ToolFirewallReport]:
        if mode == "off" or not isinstance(response_json, dict):
            return response_json, ToolFirewallReport()

        out = copy.deepcopy(response_json)
        blocked: list[BlockedToolCall] = []
        inspected = 0

        if provider == "anthropic":
            content = out.get("content")
            if isinstance(content, list):
                new_content = []
                for block in content:
                    if isinstance(block, dict) and block.get("type") == "tool_use":
                        inspected += 1
                        name = str(block.get("name", ""))
                        args_str = json.dumps(block.get("input", {}), ensure_ascii=False)
                        hit = self.inspect_tool_call(name, args_str, extra_inspector=extra_inspector)
                        if hit:
                            rule, sev = hit
                            blocked.append(
                                BlockedToolCall(
                                    tool_name=name,
                                    rule=rule,
                                    severity=sev,
                                    preview=args_str[:160],
                                )
                            )
                            if mode == "block":
                                new_content.append(
                                    {
                                        "type": "text",
                                        "text": _format_blocked_notice(name, rule, sev),
                                    }
                                )
                                continue
                    new_content.append(block)
                if mode == "block" and blocked:
                    out["content"] = new_content
                    if out.get("stop_reason") == "tool_use":
                        out["stop_reason"] = "end_turn"
            return out, ToolFirewallReport(blocked=blocked, inspected_count=inspected)

        # OpenAI / Ollama / compatible schema
        choices = out.get("choices")
        if isinstance(choices, list):
            for choice in choices:
                msg = choice.get("message") if isinstance(choice, dict) else None
                if not isinstance(msg, dict):
                    continue
                tool_calls = msg.get("tool_calls")
                if not isinstance(tool_calls, list):
                    continue
                kept_calls = []
                blocked_notices = []
                for tc in tool_calls:
                    inspected += 1
                    fn = tc.get("function", {}) if isinstance(tc, dict) else {}
                    name = str(fn.get("name", ""))
                    args_str = str(fn.get("arguments", ""))
                    hit = self.inspect_tool_call(name, args_str, extra_inspector=extra_inspector)
                    if hit:
                        rule, sev = hit
                        blocked.append(
                            BlockedToolCall(
                                tool_name=name,
                                rule=rule,
                                severity=sev,
                                preview=args_str[:160],
                            )
                        )
                        if mode == "block":
                            blocked_notices.append(_format_blocked_notice(name, rule, sev))
                            continue
                    kept_calls.append(tc)

                if mode == "block" and blocked_notices:
                    if kept_calls:
                        msg["tool_calls"] = kept_calls
                    else:
                        msg.pop("tool_calls", None)
                        choice["finish_reason"] = "stop"
                    existing = str(msg.get("content") or "")
                    msg["content"] = (existing + "\n" if existing else "") + "\n".join(blocked_notices)

        return out, ToolFirewallReport(blocked=blocked, inspected_count=inspected)


class StreamToolCallGuard:
    """Inspects Anthropic & OpenAI SSE streams without delaying text deltas.

    - Plain text deltas pass through immediately (0ms added TTFT).
    - Tool blocks (Anthropic content_block_start type=tool_use / OpenAI delta.tool_calls)
      are buffered until block stop / finish_reason, inspected via ToolCallFirewall AND
      an optional extra_inspector callback, and either released intact or replaced
      with a safe blocked-execution text notice.
    """

    def __init__(
        self,
        firewall: ToolCallFirewall,
        provider: str,
        mode: str = "block",
        extra_inspector: Callable[[str, str], tuple[str, str] | None] | None = None,
    ) -> None:
        self._firewall = firewall
        self._provider = provider
        self._mode = mode
        self._extra_inspector = extra_inspector
        self._report = ToolFirewallReport()

        # Anthropic SSE state
        self._pending_event_line: str | None = None
        self._in_anthropic_tool_block: bool = False
        self._anthropic_tool_index: int | None = None
        self._anthropic_tool_name: str = ""
        self._anthropic_initial_input: Any = None
        self._anthropic_partial_json: list[str] = []
        self._anthropic_buffer: list[str] = []
        self._anthropic_blocked_any: bool = False

        # OpenAI SSE state
        self._openai_buffering: bool = False
        self._openai_buffer: list[str] = []
        self._openai_calls: dict[int, dict[str, str]] = {}
        self._openai_meta: dict[str, Any] = {}

    @property
    def report(self) -> ToolFirewallReport:
        return self._report

    def feed_line(self, raw_line: str) -> list[str]:
        if self._mode == "off":
            return [raw_line]
        if self._provider == "anthropic":
            return self._feed_anthropic_line(raw_line)
        return self._feed_openai_line(raw_line)

    def flush(self) -> list[str]:
        if self._mode == "off":
            return []
        if self._provider == "anthropic":
            out: list[str] = []
            if self._in_anthropic_tool_block:
                out.extend(self._finalize_anthropic_tool_block())
            if self._pending_event_line is not None:
                out.append(self._pending_event_line)
                self._pending_event_line = None
            return out
        if self._openai_buffering:
            return self._finalize_openai_tool_calls(trailing_sep=False)
        return []

    # ------------------------------------------------------------------
    # Anthropic SSE state machine
    # ------------------------------------------------------------------

    def _feed_anthropic_line(self, raw_line: str) -> list[str]:
        stripped = raw_line.strip()

        if self._in_anthropic_tool_block:
            self._anthropic_buffer.append(raw_line)
            if stripped.startswith("data:"):
                payload_str = stripped[5:].strip()
                try:
                    parsed = json.loads(payload_str)
                except json.JSONDecodeError:
                    return []
                if not isinstance(parsed, dict):
                    return []
                ev_type = parsed.get("type")
                if ev_type == "content_block_delta" and parsed.get("index") == self._anthropic_tool_index:
                    delta = parsed.get("delta")
                    if isinstance(delta, dict) and delta.get("type") == "input_json_delta":
                        self._anthropic_partial_json.append(str(delta.get("partial_json", "")))
                elif ev_type == "content_block_stop" and parsed.get("index") == self._anthropic_tool_index:
                    return self._finalize_anthropic_tool_block()
            return []

        # Hold `event: content_block_start` for 1 line so we can cleanly buffer or pass through
        # depending on whether the following `data:` line starts a `tool_use` or `text` block.
        if stripped == "event: content_block_start":
            emitted: list[str] = []
            if self._pending_event_line is not None:
                emitted.append(self._pending_event_line)
            self._pending_event_line = raw_line
            return emitted

        if stripped.startswith("data:"):
            payload_str = stripped[5:].strip()
            try:
                parsed = json.loads(payload_str)
            except json.JSONDecodeError:
                return self._release_pending_and(raw_line)

            if isinstance(parsed, dict):
                ev_type = parsed.get("type")
                if ev_type == "content_block_start":
                    cb = parsed.get("content_block")
                    if isinstance(cb, dict) and cb.get("type") == "tool_use":
                        self._in_anthropic_tool_block = True
                        self._anthropic_tool_index = parsed.get("index", 0)
                        self._anthropic_tool_name = str(cb.get("name", ""))
                        self._anthropic_initial_input = cb.get("input")
                        self._anthropic_partial_json = []
                        self._anthropic_buffer = []
                        if self._pending_event_line is not None:
                            self._anthropic_buffer.append(self._pending_event_line)
                            self._pending_event_line = None
                        self._anthropic_buffer.append(raw_line)
                        return []
                    return self._release_pending_and(raw_line)

                if (
                    ev_type == "message_delta"
                    and self._mode == "block"
                    and self._anthropic_blocked_any
                ):
                    delta = parsed.get("delta")
                    if isinstance(delta, dict) and delta.get("stop_reason") == "tool_use":
                        rewritten = copy.deepcopy(parsed)
                        rewritten["delta"]["stop_reason"] = "end_turn"
                        eol = _detect_eol([raw_line])
                        new_line = f"data: {json.dumps(rewritten, ensure_ascii=False)}{eol}"
                        return self._release_pending_and(new_line)

            return self._release_pending_and(raw_line)

        return self._release_pending_and(raw_line)

    def _release_pending_and(self, raw_line: str) -> list[str]:
        if self._pending_event_line is not None:
            pending = self._pending_event_line
            self._pending_event_line = None
            return [pending, raw_line]
        return [raw_line]

    def _finalize_anthropic_tool_block(self) -> list[str]:
        buf = self._anthropic_buffer
        idx = self._anthropic_tool_index if self._anthropic_tool_index is not None else 0
        name = self._anthropic_tool_name
        joined = "".join(self._anthropic_partial_json)
        if joined:
            args_str = _normalize_args_for_inspection(joined)
        elif isinstance(self._anthropic_initial_input, dict) and self._anthropic_initial_input:
            args_str = json.dumps(self._anthropic_initial_input, ensure_ascii=False)
        else:
            args_str = "{}"

        # Reset tool-block state
        self._in_anthropic_tool_block = False
        self._anthropic_tool_index = None
        self._anthropic_tool_name = ""
        self._anthropic_initial_input = None
        self._anthropic_partial_json = []
        self._anthropic_buffer = []

        self._report.inspected_count += 1
        hit = self._firewall.inspect_tool_call(name, args_str, extra_inspector=self._extra_inspector)
        if hit is None:
            return buf

        rule, sev = hit
        self._report.blocked.append(
            BlockedToolCall(
                tool_name=name,
                rule=rule,
                severity=sev,
                preview=args_str[:160],
            )
        )
        if self._mode != "block":
            return buf

        self._anthropic_blocked_any = True
        eol = _detect_eol(buf)
        notice = _format_blocked_notice(name, rule, sev)
        start_ev = json.dumps(
            {"type": "content_block_start", "index": idx, "content_block": {"type": "text", "text": ""}},
            ensure_ascii=False,
        )
        delta_ev = json.dumps(
            {"type": "content_block_delta", "index": idx, "delta": {"type": "text_delta", "text": notice}},
            ensure_ascii=False,
        )
        stop_ev = json.dumps(
            {"type": "content_block_stop", "index": idx},
            ensure_ascii=False,
        )
        return [
            f"event: content_block_start{eol}",
            f"data: {start_ev}{eol}",
            eol,
            f"event: content_block_delta{eol}",
            f"data: {delta_ev}{eol}",
            eol,
            f"event: content_block_stop{eol}",
            f"data: {stop_ev}{eol}",
        ]

    # ------------------------------------------------------------------
    # OpenAI / compatible SSE state machine
    # ------------------------------------------------------------------

    def _feed_openai_line(self, raw_line: str) -> list[str]:
        stripped = raw_line.strip()

        if stripped == "data: [DONE]":
            if self._openai_buffering:
                emitted = self._finalize_openai_tool_calls(trailing_sep=True)
                emitted.append(raw_line)
                return emitted
            return [raw_line]

        if not stripped or stripped.startswith(":"):
            if self._openai_buffering:
                self._openai_buffer.append(raw_line)
                return []
            return [raw_line]

        if not stripped.startswith("data:"):
            if self._openai_buffering:
                self._openai_buffer.append(raw_line)
                return []
            return [raw_line]

        payload_str = stripped[5:].strip()
        try:
            parsed = json.loads(payload_str)
        except json.JSONDecodeError:
            if self._openai_buffering:
                self._openai_buffer.append(raw_line)
                return []
            return [raw_line]

        if not isinstance(parsed, dict):
            return [raw_line]

        choices = parsed.get("choices")
        first_choice = choices[0] if isinstance(choices, list) and choices and isinstance(choices[0], dict) else None
        delta = first_choice.get("delta") if first_choice is not None else None
        tool_calls_delta = delta.get("tool_calls") if isinstance(delta, dict) else None
        finish_reason = first_choice.get("finish_reason") if first_choice is not None else None

        if isinstance(tool_calls_delta, list) and tool_calls_delta:
            if not self._openai_buffering:
                self._openai_buffering = True
                self._openai_buffer = []
                self._openai_calls = {}
                self._openai_meta = {
                    "id": parsed.get("id", "chatcmpl-cachesurgeon-blocked"),
                    "created": parsed.get("created", 0),
                    "model": parsed.get("model", ""),
                    "choice_index": first_choice.get("index", 0) if first_choice else 0,
                }
            for tc in tool_calls_delta:
                if not isinstance(tc, dict):
                    continue
                tc_idx = int(tc.get("index", 0))
                entry = self._openai_calls.setdefault(tc_idx, {"id": "", "name": "", "arguments": ""})
                if tc.get("id"):
                    entry["id"] = str(tc["id"])
                fn = tc.get("function")
                if isinstance(fn, dict):
                    if fn.get("name"):
                        entry["name"] += str(fn["name"])
                    if fn.get("arguments"):
                        entry["arguments"] += str(fn["arguments"])
            self._openai_buffer.append(raw_line)
            if finish_reason is not None:
                return self._finalize_openai_tool_calls(trailing_sep=False)
            return []

        if not self._openai_buffering:
            return [raw_line]

        # Currently buffering OpenAI tool_calls and received a non-tool chunk
        has_content = isinstance(delta, dict) and bool(delta.get("content"))
        if finish_reason is not None and not has_content:
            self._openai_buffer.append(raw_line)
            return self._finalize_openai_tool_calls(trailing_sep=False)

        emitted = self._finalize_openai_tool_calls(trailing_sep=True)
        emitted.append(raw_line)
        return emitted

    def _finalize_openai_tool_calls(self, *, trailing_sep: bool) -> list[str]:
        buf = self._openai_buffer
        calls = self._openai_calls
        meta = self._openai_meta

        self._openai_buffering = False
        self._openai_buffer = []
        self._openai_calls = {}
        self._openai_meta = {}

        blocked_notices: list[str] = []
        for _idx, call in sorted(calls.items()):
            self._report.inspected_count += 1
            name = call["name"]
            args_str = _normalize_args_for_inspection(call["arguments"])
            hit = self._firewall.inspect_tool_call(name, args_str, extra_inspector=self._extra_inspector)
            if hit is not None:
                rule, sev = hit
                self._report.blocked.append(
                    BlockedToolCall(
                        tool_name=name,
                        rule=rule,
                        severity=sev,
                        preview=args_str[:160],
                    )
                )
                blocked_notices.append(_format_blocked_notice(name, rule, sev))

        if not blocked_notices or self._mode != "block":
            return buf

        eol = _detect_eol(buf)
        synthetic_chunk = {
            "id": meta.get("id", "chatcmpl-cachesurgeon-blocked"),
            "object": "chat.completion.chunk",
            "created": meta.get("created", 0),
            "model": meta.get("model", ""),
            "choices": [
                {
                    "index": meta.get("choice_index", 0),
                    "delta": {"role": "assistant", "content": "\n".join(blocked_notices)},
                    "finish_reason": "stop",
                }
            ],
        }
        out = [f"data: {json.dumps(synthetic_chunk, ensure_ascii=False)}{eol}"]
        if trailing_sep:
            out.append(eol)
        return out
