"""Active Prefix-Cache Surgeon & Byte-Level Prefix-Diff X-Ray Engine."""

from __future__ import annotations

import copy
import hashlib
import json
import re
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any

MAX_ANTHROPIC_CACHE_BREAKPOINTS = 4

# Volatile metadata patterns that destroy strict top-down KV prefix caching
_ISO_TS_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b"
)
_UUID_LINE_RE = re.compile(
    r"(?:request[_-]?id|trace[_-]?id|turn[_-]?id|correlation[_-]?id)\s*[:=]\s*[A-Za-z0-9_-]{8,64}",
    re.IGNORECASE,
)


def _canonicalize(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: _canonicalize(obj[k]) for k in sorted(obj.keys())}
    if isinstance(obj, list):
        return [_canonicalize(v) for v in obj]
    return obj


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


def _extract_prefix_slice(payload: dict[str, Any], provider: str) -> dict[str, Any]:
    """Extracts the static cacheable prefix (tools + system + early messages)."""
    prefix: dict[str, Any] = {}
    if "tools" in payload:
        prefix["tools"] = payload["tools"]
    if provider == "anthropic":
        if "system" in payload:
            prefix["system"] = payload["system"]
    else:
        msgs = payload.get("messages")
        if isinstance(msgs, list):
            prefix["system_messages"] = [
                m for m in msgs if isinstance(m, dict) and m.get("role") in ("system", "developer")
            ]
    return prefix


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

    cleaned = _ISO_TS_RE.sub(_capture_ts, text)
    cleaned = _UUID_LINE_RE.sub(_capture_uid, cleaned)
    return cleaned, relocated


def _append_relocated_to_last_user(messages: list[Any], relocated: list[str]) -> bool:
    if not relocated or not messages:
        return False
    note = "\n[CacheSurgeon relocated dynamic metadata: " + "; ".join(relocated[:6]) + "]"
    for idx in range(len(messages) - 1, -1, -1):
        msg = messages[idx]
        if isinstance(msg, dict) and msg.get("role") == "user":
            content = msg.get("content")
            if isinstance(content, str):
                msg["content"] = content + note
                return True
            if isinstance(content, list):
                content.append({"type": "text", "text": note.strip()})
                return True
    return False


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


def _count_anthropic_cache_breakpoints(payload: dict[str, Any]) -> int:
    """Counts existing Anthropic cache_control breakpoints across tools, system, and messages."""
    count = 0
    tools = payload.get("tools")
    if isinstance(tools, list):
        for tool in tools:
            if isinstance(tool, dict) and isinstance(tool.get("cache_control"), dict):
                count += 1
    sys_val = payload.get("system")
    if isinstance(sys_val, list):
        for block in sys_val:
            if isinstance(block, dict) and isinstance(block.get("cache_control"), dict):
                count += 1
    msgs = payload.get("messages")
    if isinstance(msgs, list):
        for msg in msgs:
            if not isinstance(msg, dict):
                continue
            if isinstance(msg.get("cache_control"), dict):
                count += 1
            content = msg.get("content")
            if isinstance(content, list):
                for part in content:
                    if isinstance(part, dict) and isinstance(part.get("cache_control"), dict):
                        count += 1
    return count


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
    ) -> tuple[dict[str, Any], PrefixHealReport]:
        raw_prefix = _extract_prefix_slice(payload, provider)
        raw_hash = _sha256_short(raw_prefix)
        raw_json = json.dumps(raw_prefix, ensure_ascii=False)

        if not enabled:
            prev_raw, prev_healed = self._get_last_hashes(session_id)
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
                fixes.append("relocated_volatile_system_metadata")
                msgs = out.get("messages")
                if isinstance(msgs, list):
                    _append_relocated_to_last_user(msgs, relocated_all)

        # 3. Auto-inject Anthropic ephemeral cache_control breakpoints if missing (capped at 4 total)
        if provider == "anthropic" and inject_anthropic_cache_control:
            injected = False
            breakpoints = _count_anthropic_cache_breakpoints(out)
            sys_val = out.get("system")
            if breakpoints < MAX_ANTHROPIC_CACHE_BREAKPOINTS:
                if isinstance(sys_val, str) and len(sys_val) >= 200:
                    out["system"] = [
                        {
                            "type": "text",
                            "text": sys_val,
                            "cache_control": {"type": "ephemeral"},
                        }
                    ]
                    breakpoints += 1
                    injected = True
                elif isinstance(sys_val, list) and sys_val:
                    last_sys = sys_val[-1]
                    if isinstance(last_sys, dict) and "cache_control" not in last_sys:
                        last_sys["cache_control"] = {"type": "ephemeral"}
                        breakpoints += 1
                        injected = True
            if (
                breakpoints < MAX_ANTHROPIC_CACHE_BREAKPOINTS
                and isinstance(out.get("tools"), list)
                and out["tools"]
            ):
                last_tool = out["tools"][-1]
                if isinstance(last_tool, dict) and "cache_control" not in last_tool:
                    last_tool["cache_control"] = {"type": "ephemeral"}
                    breakpoints += 1
                    injected = True
            if injected:
                fixes.append("injected_anthropic_cache_control")

        healed_prefix = _extract_prefix_slice(out, provider)
        healed_hash = _sha256_short(healed_prefix)
        healed_json = json.dumps(healed_prefix, ensure_ascii=False)

        prev_raw, prev_healed = self._get_last_hashes(session_id)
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
        )
