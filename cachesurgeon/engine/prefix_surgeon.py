"""Active Prefix-Cache Surgeon & Byte-Level Prefix-Diff X-Ray Engine."""

from __future__ import annotations

import copy
import fnmatch
import hashlib
import json
import re
from collections import OrderedDict
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from cachesurgeon.engine.tool_result_surgeon import ToolResultReport, ToolResultSurgeon

MAX_ANTHROPIC_CACHE_BREAKPOINTS = 4
_FIRST_SENTENCE_END_RE = re.compile(r"[.!?](?: |\n)")

# Volatile metadata patterns that destroy strict top-down KV prefix caching
_ISO_TS_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b"
)
_UUID_LINE_RE = re.compile(
    r"(?:request[_-]?id|trace[_-]?id|turn[_-]?id|correlation[_-]?id"
    r"|(?:poll[_-]?)?(?:delivery[_-]?)?(?:session[_-]?)?nonce"
    r"|reminder[_-]?id|launch[_-]?id|spawn[_-]?id|agent[_-]?run[_-]?id)"
    r"\s*[:=]\s*[A-Za-z0-9_-]{8,64}",
    re.IGNORECASE,
)
_CCH_ATTR_RE = re.compile(r"\bcch=[0-9a-fA-F]{4,16}\b")


def _canonicalize(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: _canonicalize(obj[k]) for k in sorted(obj.keys())}
    if isinstance(obj, list):
        return [_canonicalize(v) for v in obj]
    return obj


def _extract_tool_name(tool: Any) -> str:
    """Extracts the declared tool name across OpenAI Chat, Responses, and Anthropic schemas."""
    if isinstance(tool, dict):
        fn = tool.get("function")
        if isinstance(fn, dict) and fn.get("name"):
            return str(fn["name"]).strip()
        if tool.get("name"):
            return str(tool["name"]).strip()
    return ""


def _extract_protected_tool_names(
    payload: dict[str, Any], provider: str, api_style: str | None = None
) -> set[str]:
    """Collects tool names referenced by tool_choice or active conversation history."""
    protected: set[str] = set()
    if not isinstance(payload, dict):
        return protected

    tool_choice = payload.get("tool_choice")
    if isinstance(tool_choice, dict):
        tc_type = tool_choice.get("type")
        if tc_type in ("tool", "custom"):
            name = str(tool_choice.get("name") or "").strip()
            if name:
                protected.add(name)
        elif tc_type == "function":
            fn = tool_choice.get("function")
            if isinstance(fn, dict):
                name = str(fn.get("name") or "").strip()
                if name:
                    protected.add(name)
            name = str(tool_choice.get("name") or "").strip()
            if name:
                protected.add(name)
        elif tc_type == "allowed_tools":
            allowed = tool_choice.get("tools")
            if isinstance(allowed, list):
                for entry in allowed:
                    if not isinstance(entry, dict):
                        continue
                    name = str(entry.get("name") or "").strip()
                    if name:
                        protected.add(name)
                    fn = entry.get("function")
                    if isinstance(fn, dict):
                        fn_name = str(fn.get("name") or "").strip()
                        if fn_name:
                            protected.add(fn_name)

    messages = payload.get("messages")
    if isinstance(messages, list):
        for msg in messages:
            if not isinstance(msg, dict):
                continue
            tool_calls = msg.get("tool_calls")
            if isinstance(tool_calls, list):
                for tc in tool_calls:
                    if not isinstance(tc, dict):
                        continue
                    fn = tc.get("function")
                    if isinstance(fn, dict):
                        name = str(fn.get("name") or "").strip()
                        if name:
                            protected.add(name)
                    else:
                        name = str(tc.get("name") or "").strip()
                        if name:
                            protected.add(name)
            content = msg.get("content")
            if isinstance(content, list):
                for part in content:
                    if isinstance(part, dict) and part.get("type") == "tool_use":
                        name = str(part.get("name") or "").strip()
                        if name:
                            protected.add(name)

    if _is_responses_payload(payload, provider, api_style=api_style) or isinstance(payload.get("input"), list):
        inp = payload.get("input")
        if isinstance(inp, list):
            for item in inp:
                if isinstance(item, dict) and item.get("type") in ("function_call", "custom_tool_call"):
                    name = str(item.get("name") or "").strip()
                    if name:
                        protected.add(name)

    return protected


def _tool_sort_key(tool: Any) -> str:
    if isinstance(tool, dict):
        fn = tool.get("function")
        if isinstance(fn, dict) and fn.get("name"):
            return str(fn["name"])
        if tool.get("name"):
            return str(tool["name"])
    return json.dumps(tool, sort_keys=True, default=str)


def _sha256_short(obj: Any) -> str:
    encoded = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()[:16]


def _is_responses_payload(
    payload: dict[str, Any], provider: str, api_style: str | None = None
) -> bool:
    if api_style == "responses":
        return True
    if api_style in ("chat_completions", "messages") or provider == "anthropic":
        return False
    return "messages" not in payload and ("input" in payload or "instructions" in payload)


def _extract_prefix_slice(
    payload: dict[str, Any], provider: str, api_style: str | None = None
) -> dict[str, Any]:
    """Extracts the static cacheable prefix (tools + system/instructions + early system messages)."""
    prefix: dict[str, Any] = {}
    if "tools" in payload:
        prefix["tools"] = payload["tools"]
    if provider == "anthropic":
        if "system" in payload:
            prefix["system"] = payload["system"]
    elif _is_responses_payload(payload, provider, api_style=api_style):
        if "instructions" in payload:
            prefix["instructions"] = payload["instructions"]
        inp = payload.get("input")
        if isinstance(inp, list):
            prefix["system_messages"] = [
                m for m in inp if isinstance(m, dict) and m.get("role") in ("system", "developer")
            ]
    else:
        msgs = payload.get("messages")
        if isinstance(msgs, list):
            prefix["system_messages"] = [
                m for m in msgs if isinstance(m, dict) and m.get("role") in ("system", "developer")
            ]
    return prefix


def _collect_anthropic_cache_controls(payload: dict[str, Any]) -> tuple[list[Any], bool, tuple[int, int | None] | None]:
    """Collects Anthropic cache_control objects, flags unsupported shapes, and finds exact last message breakpoint.

    Returns (cache_controls, has_unsupported_shape, last_msg_bp) where last_msg_bp is
    (message_index, content_part_index_or_None).
    """
    controls: list[Any] = []
    unsupported = False
    last_msg_bp: tuple[int, int | None] | None = None

    tools = payload.get("tools")
    if isinstance(tools, list):
        for tool in tools:
            if isinstance(tool, dict) and "cache_control" in tool:
                cc = tool.get("cache_control")
                controls.append(cc)
                if not isinstance(cc, dict):
                    unsupported = True

    sys_val = payload.get("system")
    if isinstance(sys_val, list):
        for block in sys_val:
            if isinstance(block, dict) and "cache_control" in block:
                cc = block.get("cache_control")
                controls.append(cc)
                if not isinstance(cc, dict):
                    unsupported = True

    msgs = payload.get("messages")
    if isinstance(msgs, list):
        for m_idx, msg in enumerate(msgs):
            if not isinstance(msg, dict):
                continue
            if "cache_control" in msg:
                cc = msg.get("cache_control")
                controls.append(cc)
                if not isinstance(cc, dict):
                    unsupported = True
                last_msg_bp = (m_idx, None)
            content = msg.get("content")
            if isinstance(content, list):
                for p_idx, part in enumerate(content):
                    if not isinstance(part, dict):
                        continue
                    if "cache_control" in part:
                        cc = part.get("cache_control")
                        controls.append(cc)
                        if not isinstance(cc, dict):
                            unsupported = True
                        last_msg_bp = (m_idx, p_idx)
                    # Nested cache_control inside tool_result.content is an unsupported/ambiguous shape
                    nested_content = part.get("content")
                    if isinstance(nested_content, list):
                        for sub in nested_content:
                            if isinstance(sub, dict) and "cache_control" in sub:
                                controls.append(sub.get("cache_control"))
                                unsupported = True

    if len(controls) > MAX_ANTHROPIC_CACHE_BREAKPOINTS:
        unsupported = True

    return controls, unsupported, last_msg_bp


def _classify_anthropic_requested_ttl(controls: list[Any]) -> tuple[str, bool]:
    """Returns (requested_ttl, ttl_is_clean) where requested_ttl is '5m', '1h', 'mixed', 'unknown', or 'none'."""
    if not controls:
        return "none", False

    ttls: set[str] = set()
    for cc in controls:
        if not isinstance(cc, dict):
            return "unknown", False
        if cc.get("type") != "ephemeral":
            return "unknown", False
        raw_ttl = cc.get("ttl")
        if raw_ttl is None:
            ttls.add("5m")
        else:
            norm = str(raw_ttl).strip().lower()
            if norm in ("5m", "1h"):
                ttls.add(norm)
            else:
                return "unknown", False

    if len(ttls) > 1:
        return "mixed", False
    ttl = next(iter(ttls))
    return ttl, True


def extract_cache_isolation_hash(
    payload: dict[str, Any], provider: str, api_style: str | None = None
) -> tuple[str, str, bool]:
    """Returns (canonical_prefix_hash, requested_ttl, projection_supported).

    Covers tools, system/instructions, prompt_cache_key, and the exact Anthropic message/part prefix
    up to the last cache_control breakpoint. Produces a one-way SHA-256 digest without retaining raw prompts.
    """
    scope: dict[str, Any] = _extract_prefix_slice(payload, provider, api_style=api_style)
    if isinstance(payload.get("prompt_cache_key"), str) and payload["prompt_cache_key"].strip():
        scope["prompt_cache_key"] = payload["prompt_cache_key"].strip()
    if provider == "anthropic":
        controls, unsupported, last_msg_bp = _collect_anthropic_cache_controls(payload)
        requested_ttl, ttl_clean = _classify_anthropic_requested_ttl(controls)
        msgs = payload.get("messages")
        if isinstance(msgs, list) and last_msg_bp is not None:
            m_idx, p_idx = last_msg_bp
            prefix_msgs: list[Any] = list(msgs[:m_idx])
            bp_msg = msgs[m_idx]
            if p_idx is not None and isinstance(bp_msg, dict) and isinstance(bp_msg.get("content"), list):
                trimmed_msg = dict(bp_msg)
                trimmed_msg["content"] = bp_msg["content"][: p_idx + 1]
                prefix_msgs.append(trimmed_msg)
            else:
                prefix_msgs.append(bp_msg)
            scope["cached_messages_prefix"] = prefix_msgs
        projection_supported = (not unsupported) and ttl_clean and requested_ttl in ("5m", "1h")
    else:
        requested_ttl = "provider_default"
        projection_supported = False
    canonical = _canonicalize(scope)
    encoded = json.dumps(canonical, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()[:24], requested_ttl, projection_supported


def _strip_volatile(text: str) -> tuple[str, list[str]]:
    """Removes per-second timestamps & trace IDs from static system text, returning relocated snippets."""
    relocated: list[str] = []

    def _capture_ts(match: re.Match[str]) -> str:
        val = match.group(0)
        relocated.append(f"timestamp={val}")
        return val[:13] + ":00:00"

    def _capture_uid(match: re.Match[str]) -> str:
        val = match.group(0)
        relocated.append(val)
        key = val.split(":", 1)[0].split("=", 1)[0].strip()
        return f"{key}=[relocated]"

    def _capture_cch(match: re.Match[str]) -> str:
        val = match.group(0)
        relocated.append(val)
        return "cch=[relocated]"

    cleaned = _ISO_TS_RE.sub(_capture_ts, text)
    cleaned = _UUID_LINE_RE.sub(_capture_uid, cleaned)
    cleaned = _CCH_ATTR_RE.sub(_capture_cch, cleaned)
    return cleaned, relocated


def _format_relocated_note(relocated: list[str]) -> str:
    summary = "; ".join(relocated[:6])
    if len(relocated) > 6:
        summary += f"; ... (+{len(relocated) - 6} more relocated snippets)"
    return f"\n[CacheSurgeon relocated dynamic metadata: {summary}]"


def _append_relocated_to_last_user(
    messages: list[Any], relocated: list[str], *, content_part_type: str = "text"
) -> bool:
    if not relocated or not messages:
        return False
    note = _format_relocated_note(relocated)
    for idx in range(len(messages) - 1, -1, -1):
        msg = messages[idx]
        if isinstance(msg, dict) and msg.get("role") == "user":
            content = msg.get("content")
            if isinstance(content, str):
                msg["content"] = content + note
                return True
            if isinstance(content, list):
                content.append({"type": content_part_type, "text": note.strip()})
                return True
    return False


def _relocate_responses_input_tail(out: dict[str, Any], relocated: list[str]) -> bool:
    """Relocates dynamic metadata only at the tail of Responses `input` to avoid mid-prefix cache busts."""
    if not relocated or "input" not in out:
        return False
    note = _format_relocated_note(relocated)
    inp = out.get("input")
    if isinstance(inp, str):
        out["input"] = inp + note
        return True
    if isinstance(inp, list) and inp:
        tail = inp[-1]
        if isinstance(tail, dict) and tail.get("role") == "user":
            return _append_relocated_to_last_user([tail], relocated, content_part_type="input_text")
    return False


def _compact_description_text(desc: str, max_chars: int) -> str:
    if len(desc) <= max_chars:
        return desc
    if max_chars <= 3:
        return desc[: max(0, max_chars)]
    match = _FIRST_SENTENCE_END_RE.search(desc)
    if match is not None:
        first_sentence = desc[: match.start() + 1]
        if 40 <= len(first_sentence) <= max_chars:
            return first_sentence
    return desc[: max_chars - 3].rstrip() + "..."


def _compact_schema_properties(schema: Any, max_chars: int) -> tuple[Any, int]:
    if not isinstance(schema, dict):
        return schema, 0
    trimmed = 0
    out = dict(schema)
    props = out.get("properties")
    if isinstance(props, dict):
        new_props: dict[str, Any] = {}
        for prop_name, prop_spec in props.items():
            if isinstance(prop_spec, dict):
                new_spec = dict(prop_spec)
                desc = new_spec.get("description")
                if isinstance(desc, str) and len(desc) > max_chars:
                    shortened = _compact_description_text(desc, max_chars)
                    trimmed += max(0, len(desc) - len(shortened))
                    new_spec["description"] = shortened
                if isinstance(new_spec.get("properties"), dict):
                    new_spec, sub_trimmed = _compact_schema_properties(new_spec, max_chars)
                    trimmed += sub_trimmed
                if isinstance(new_spec.get("items"), dict):
                    new_items, sub_trimmed = _compact_schema_properties(new_spec["items"], max_chars)
                    new_spec["items"] = new_items
                    trimmed += sub_trimmed
                new_props[prop_name] = new_spec
            else:
                new_props[prop_name] = prop_spec
        out["properties"] = new_props
    return out, trimmed


def _compact_tool_descriptions(tools: list[Any], max_chars: int) -> tuple[list[Any], int]:
    """Deterministically trims verbose tool and property descriptions exceeding max_chars."""
    eff_max = max(1, int(max_chars))
    total_trimmed = 0
    new_tools: list[Any] = []
    for tool in tools:
        if not isinstance(tool, dict):
            new_tools.append(tool)
            continue
        new_tool = dict(tool)
        desc = new_tool.get("description")
        if isinstance(desc, str) and len(desc) > eff_max:
            shortened = _compact_description_text(desc, eff_max)
            total_trimmed += max(0, len(desc) - len(shortened))
            new_tool["description"] = shortened
        for schema_key in ("parameters", "input_schema"):
            if isinstance(new_tool.get(schema_key), dict):
                new_schema, sub = _compact_schema_properties(new_tool[schema_key], eff_max)
                new_tool[schema_key] = new_schema
                total_trimmed += sub
        fn = new_tool.get("function")
        if isinstance(fn, dict):
            new_fn = dict(fn)
            fn_desc = new_fn.get("description")
            if isinstance(fn_desc, str) and len(fn_desc) > eff_max:
                shortened = _compact_description_text(fn_desc, eff_max)
                total_trimmed += max(0, len(fn_desc) - len(shortened))
                new_fn["description"] = shortened
            for schema_key in ("parameters", "input_schema"):
                if isinstance(new_fn.get(schema_key), dict):
                    new_schema, sub = _compact_schema_properties(new_fn[schema_key], eff_max)
                    new_fn[schema_key] = new_schema
                    total_trimmed += sub
            new_tool["function"] = new_fn
        new_tools.append(new_tool)
    return new_tools, total_trimmed // 4


@dataclass
class PrefixHealReport:
    raw_prefix_hash: str
    healed_prefix_hash: str
    fixes_applied: list[str] = field(default_factory=list)
    relocated_snippets: list[str] = field(default_factory=list)
    estimated_prefix_tokens: int = 0
    previous_raw_matched: bool = False
    previous_healed_matched: bool = False
    cache_miss_prevented: bool = False
    raw_preview: str = ""
    healed_preview: str = ""
    pruned_tools: list[str] = field(default_factory=list)
    estimated_schema_tokens_pruned: int = 0
    estimated_description_tokens_saved: int = 0


def _iter_anthropic_cache_control_dicts(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """Collects Anthropic cache_control dicts in evaluation order (tools -> system -> messages)."""
    out: list[dict[str, Any]] = []
    tools = payload.get("tools")
    if isinstance(tools, list):
        for tool in tools:
            if isinstance(tool, dict) and isinstance(tool.get("cache_control"), dict):
                out.append(tool["cache_control"])
    sys_val = payload.get("system")
    if isinstance(sys_val, list):
        for block in sys_val:
            if isinstance(block, dict) and isinstance(block.get("cache_control"), dict):
                out.append(block["cache_control"])
    msgs = payload.get("messages")
    if isinstance(msgs, list):
        for msg in msgs:
            if not isinstance(msg, dict):
                continue
            if isinstance(msg.get("cache_control"), dict):
                out.append(msg["cache_control"])
            content = msg.get("content")
            if isinstance(content, list):
                for part in content:
                    if isinstance(part, dict) and isinstance(part.get("cache_control"), dict):
                        out.append(part["cache_control"])
    return out


def _normalize_anthropic_ttl_order(payload: dict[str, Any]) -> tuple[str, bool]:
    """Promotes earlier 5m/implicit breakpoints before any 1h breakpoint to keep TTL ordering monotonic.

    Returns (recommended_early_ttl, normalized_any).
    """
    controls = _iter_anthropic_cache_control_dicts(payload)
    if not controls:
        return "", False
    last_1h_idx = -1
    for idx, cc in enumerate(controls):
        if cc.get("type") == "ephemeral" and str(cc.get("ttl") or "5m").strip().lower() == "1h":
            last_1h_idx = idx
    if last_1h_idx < 0:
        return "", False
    normalized = False
    for idx in range(last_1h_idx):
        cc = controls[idx]
        if cc.get("type") == "ephemeral" and str(cc.get("ttl") or "5m").strip().lower() != "1h":
            cc["ttl"] = "1h"
            normalized = True
    return "1h", normalized


def _count_anthropic_cache_breakpoints(payload: dict[str, Any]) -> int:
    """Counts existing Anthropic cache_control breakpoints across tools, system, and messages."""
    return len(_iter_anthropic_cache_control_dicts(payload))


class PrefixSurgeon:
    """Heals prompt prefixes in flight and tracks byte-level cache stability per session."""

    def __init__(self, max_sessions: int = 2048) -> None:
        self._max_sessions = max(1, max_sessions)
        self._last_hashes: OrderedDict[str, tuple[str, str]] = OrderedDict()

    def _get_last_hashes(self, session_id: str) -> tuple[str, str]:
        if session_id in self._last_hashes:
            self._last_hashes.move_to_end(session_id)
            return self._last_hashes[session_id]
        return ("", "")

    def _set_last_hashes(self, session_id: str, raw_hash: str, healed_hash: str) -> None:
        self._last_hashes[session_id] = (raw_hash, healed_hash)
        self._last_hashes.move_to_end(session_id)
        while len(self._last_hashes) > self._max_sessions:
            self._last_hashes.popitem(last=False)

    def heal(
        self,
        payload: dict[str, Any],
        provider: str = "openai",
        session_id: str = "default",
        enabled: bool = True,
        relocate_timestamps: bool = True,
        inject_anthropic_cache_control: bool = True,
        api_style: str | None = None,
        record_history: bool = True,
        schema_pruning_mode: str = "off",
        tool_allowlist: Sequence[str] = (),
        tool_denylist: Sequence[str] = (),
        schema_compact_descriptions: bool = False,
        schema_description_max_chars: int = 240,
    ) -> tuple[dict[str, Any], PrefixHealReport]:
        is_responses = _is_responses_payload(payload, provider, api_style=api_style)
        raw_prefix = _extract_prefix_slice(payload, provider, api_style=api_style)
        raw_hash = _sha256_short(raw_prefix)
        raw_json = json.dumps(raw_prefix, ensure_ascii=False)

        if not enabled:
            prev_raw, prev_healed = self._get_last_hashes(session_id)
            if record_history:
                self._set_last_hashes(session_id, raw_hash, raw_hash)
            return payload, PrefixHealReport(
                raw_prefix_hash=raw_hash,
                healed_prefix_hash=raw_hash,
                estimated_prefix_tokens=max(1, len(raw_json) // 4),
                previous_raw_matched=(prev_raw == raw_hash),
                previous_healed_matched=(prev_healed == raw_hash),
                raw_preview=raw_json[:320],
                healed_preview=raw_json[:320],
            )

        out = copy.deepcopy(payload)
        fixes: list[str] = []
        relocated_all: list[str] = []
        pruned_tools: list[str] = []
        estimated_schema_tokens_pruned = 0
        estimated_description_tokens_saved = 0

        # 0. Optional MCP tool schema pruning (allowlist / denylist) with tool_choice & history protection
        pruning_mode = (schema_pruning_mode or "off").strip().lower()
        if pruning_mode in ("allowlist", "denylist") and isinstance(out.get("tools"), list) and out["tools"]:
            allow_patterns = [str(p).strip() for p in (tool_allowlist or ()) if str(p).strip()]
            deny_patterns = [str(p).strip() for p in (tool_denylist or ()) if str(p).strip()]
            run_pruning = (pruning_mode == "allowlist" and bool(allow_patterns)) or (
                pruning_mode == "denylist" and bool(deny_patterns)
            )
            if run_pruning:
                protected = _extract_protected_tool_names(out, provider, api_style=api_style)
                kept: list[Any] = []
                dropped: list[Any] = []
                dropped_names: list[str] = []
                for tool in out["tools"]:
                    name = _extract_tool_name(tool)
                    is_protected = bool(name and name in protected)
                    if pruning_mode == "allowlist":
                        keep = is_protected or any(
                            fnmatch.fnmatchcase(name, pat) for pat in allow_patterns
                        )
                    else:
                        is_denied = any(fnmatch.fnmatchcase(name, pat) for pat in deny_patterns)
                        keep = is_protected or not is_denied
                    if keep:
                        kept.append(tool)
                    else:
                        dropped.append(tool)
                        if name:
                            dropped_names.append(name)

                if dropped:
                    estimated_schema_tokens_pruned = sum(
                        max(1, len(json.dumps(t, ensure_ascii=False)) // 4) for t in dropped
                    )
                    pruned_tools = sorted(dropped_names)
                    fixes.append("pruned_mcp_tool_schemas")
                    if kept:
                        out["tools"] = kept
                    else:
                        out.pop("tools", None)

        # 0.5. Optional deterministic tool description compaction (before canonical sort & hash)
        if schema_compact_descriptions and isinstance(out.get("tools"), list) and out["tools"]:
            compacted_tools, est_desc_tokens = _compact_tool_descriptions(
                out["tools"], schema_description_max_chars
            )
            if compacted_tools != out["tools"]:
                out["tools"] = compacted_tools
                estimated_description_tokens_saved = est_desc_tokens
                fixes.append("compacted_tool_descriptions")

        # 1. Deterministic tool sorting + recursive schema key canonicalization
        tools = out.get("tools")
        if isinstance(tools, list) and tools:
            sorted_tools = sorted((_canonicalize(t) for t in tools), key=_tool_sort_key)
            if json.dumps(tools, ensure_ascii=False) != json.dumps(sorted_tools, ensure_ascii=False):
                fixes.append("sorted_tools_canonical")
            out["tools"] = sorted_tools

        # 2. Relocate volatile timestamps / request IDs out of static system prefix
        if relocate_timestamps:
            if provider == "anthropic":
                system_block = out.get("system")
                if isinstance(system_block, str):
                    cleaned, rel = _strip_volatile(system_block)
                    if rel:
                        out["system"] = cleaned
                        relocated_all.extend(rel)
                elif isinstance(system_block, list):
                    for part in system_block:
                        if isinstance(part, dict) and isinstance(part.get("text"), str):
                            cleaned, rel = _strip_volatile(part["text"])
                            if rel:
                                part["text"] = cleaned
                                relocated_all.extend(rel)
            elif is_responses:
                instr = out.get("instructions")
                if isinstance(instr, str):
                    cleaned, rel = _strip_volatile(instr)
                    if rel:
                        out["instructions"] = cleaned
                        relocated_all.extend(rel)
                inp = out.get("input")
                if isinstance(inp, list):
                    last_idx = len(inp) - 1
                    for idx, item in enumerate(inp):
                        if not isinstance(item, dict):
                            continue
                        role = item.get("role")
                        if role in ("system", "developer") or (role == "user" and idx < last_idx):
                            content = item.get("content")
                            if isinstance(content, str):
                                cleaned, rel = _strip_volatile(content)
                                if rel:
                                    item["content"] = cleaned
                                    if role in ("system", "developer"):
                                        relocated_all.extend(rel)
                                    elif "stabilized_history_metadata" not in fixes:
                                        fixes.append("stabilized_history_metadata")
                            elif isinstance(content, list):
                                for part in content:
                                    if isinstance(part, dict) and isinstance(part.get("text"), str):
                                        cleaned, rel = _strip_volatile(part["text"])
                                        if rel:
                                            part["text"] = cleaned
                                            if role in ("system", "developer"):
                                                relocated_all.extend(rel)
                                            elif "stabilized_history_metadata" not in fixes:
                                                fixes.append("stabilized_history_metadata")
            else:
                messages = out.get("messages")
                if isinstance(messages, list):
                    last_idx = len(messages) - 1
                    for idx, msg in enumerate(messages):
                        if not isinstance(msg, dict):
                            continue
                        role = msg.get("role")
                        # Stabilize system/developer messages AND earlier non-latest historical turns
                        # so multi-turn agent metadata timestamps do not invalidate prefix caches.
                        if role in ("system", "developer") or (role == "user" and idx < last_idx):
                            content = msg.get("content")
                            if isinstance(content, str):
                                cleaned, rel = _strip_volatile(content)
                                if rel:
                                    msg["content"] = cleaned
                                    if role in ("system", "developer"):
                                        relocated_all.extend(rel)
                                    elif "stabilized_history_metadata" not in fixes:
                                        fixes.append("stabilized_history_metadata")
                            elif isinstance(content, list):
                                for part in content:
                                    if isinstance(part, dict) and isinstance(part.get("text"), str):
                                        cleaned, rel = _strip_volatile(part["text"])
                                        if rel:
                                            part["text"] = cleaned
                                            if role in ("system", "developer"):
                                                relocated_all.extend(rel)
                                            elif "stabilized_history_metadata" not in fixes:
                                                fixes.append("stabilized_history_metadata")

            if relocated_all:
                if is_responses:
                    if _relocate_responses_input_tail(out, relocated_all):
                        fixes.append("relocated_volatile_system_metadata")
                    else:
                        fixes.append("stabilized_volatile_system_metadata")
                else:
                    msgs = out.get("messages")
                    if isinstance(msgs, list) and _append_relocated_to_last_user(msgs, relocated_all):
                        fixes.append("relocated_volatile_system_metadata")
                    else:
                        fixes.append("stabilized_volatile_system_metadata")

        # 3. Auto-inject Anthropic ephemeral cache_control breakpoints if missing (capped at 4 total)
        if provider == "anthropic" and inject_anthropic_cache_control:
            recommended_early_ttl, ttl_normalized = _normalize_anthropic_ttl_order(out)
            if ttl_normalized:
                fixes.append("normalized_anthropic_ttl_order")
            early_cc: dict[str, Any] = (
                {"type": "ephemeral", "ttl": "1h"}
                if recommended_early_ttl == "1h"
                else {"type": "ephemeral"}
            )
            injected = False
            breakpoints = _count_anthropic_cache_breakpoints(out)
            sys_val = out.get("system")
            if breakpoints < MAX_ANTHROPIC_CACHE_BREAKPOINTS:
                if isinstance(sys_val, str) and len(sys_val) >= 200:
                    out["system"] = [
                        {
                            "type": "text",
                            "text": sys_val,
                            "cache_control": dict(early_cc),
                        }
                    ]
                    breakpoints += 1
                    injected = True
                elif isinstance(sys_val, list) and sys_val:
                    last_sys = sys_val[-1]
                    if isinstance(last_sys, dict) and "cache_control" not in last_sys:
                        last_sys["cache_control"] = dict(early_cc)
                        breakpoints += 1
                        injected = True
            if (
                breakpoints < MAX_ANTHROPIC_CACHE_BREAKPOINTS
                and isinstance(out.get("tools"), list)
                and out["tools"]
            ):
                last_tool = out["tools"][-1]
                if isinstance(last_tool, dict) and "cache_control" not in last_tool:
                    last_tool["cache_control"] = dict(early_cc)
                    breakpoints += 1
                    injected = True
            if injected:
                fixes.append("injected_anthropic_cache_control")

        healed_prefix = _extract_prefix_slice(out, provider, api_style=api_style)
        healed_hash = _sha256_short(healed_prefix)
        healed_json = json.dumps(healed_prefix, ensure_ascii=False)

        prev_raw, prev_healed = self._get_last_hashes(session_id)
        if record_history:
            self._set_last_hashes(session_id, raw_hash, healed_hash)

        prev_raw_matched = bool(prev_raw and prev_raw == raw_hash)
        prev_healed_matched = bool(prev_healed and prev_healed == healed_hash)
        cache_miss_prevented = prev_healed_matched and not prev_raw_matched

        return out, PrefixHealReport(
            raw_prefix_hash=raw_hash,
            healed_prefix_hash=healed_hash,
            fixes_applied=fixes,
            relocated_snippets=relocated_all,
            estimated_prefix_tokens=max(1, len(healed_json) // 4),
            previous_raw_matched=prev_raw_matched,
            previous_healed_matched=prev_healed_matched,
            cache_miss_prevented=cache_miss_prevented,
            raw_preview=raw_json[:320],
            healed_preview=healed_json[:320],
            pruned_tools=pruned_tools,
            estimated_schema_tokens_pruned=estimated_schema_tokens_pruned,
            estimated_description_tokens_saved=estimated_description_tokens_saved,
        )


def compact_trailing_tool_results(
    payload: dict[str, Any],
    provider: str = "openai",
    api_style: str | None = None,
    max_chars: int = 16_000,
    compaction_mode: str = "compact",
    injection_mode: str = "audit",
) -> tuple[dict[str, Any], ToolResultReport]:
    """Compacts only trailing (uncached) tool results so cached KV prefixes stay intact."""
    return ToolResultSurgeon().process(
        payload,
        provider=provider,
        api_style=api_style,
        compaction_mode=compaction_mode,
        max_chars=max_chars,
        injection_mode=injection_mode,
        trailing_only=True,
    )
