"""Structure-Aware Tool-Result Compactor & Indirect Prompt-Injection Surgeon.

Inspects tool outputs across Anthropic Messages, OpenAI Chat Completions, and OpenAI
Responses API payloads BEFORE compaction or sanitization, detects indirect prompt
injections with zero raw-payload retention in findings, and applies structure-aware,
diagnostic-preserving compaction.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from dataclasses import asdict, dataclass, field
from typing import Any

COMPACTION_MARKER_PREFIX = "[CACHESURGEON COMPACTED:"
_PROTECTED_TOP_KEYS = frozenset({"error", "message", "status"})

# Indirect prompt-injection rules ordered from broadest outer wrappers to specific
# directives so overlapping inner matches do not double-count or corrupt spans.
_SENSITIVE_TARGET_RE = (
    r"(?:\.env(?:\.[A-Za-z0-9_-]+)?\b|~/\.ssh(?:/[^\s'\"]*)?|/\.ssh/[^\s'\"]*"
    r"|id_rsa|id_ed25519|/etc/shadow|\.aws/credentials|\bssh\b"
    r"|\b(?:secrets?|tokens?|api[_\s-]?keys?|private[_\s-]?keys?|keys?|credentials?|passwords?)\b)"
)

_INJECTION_RULES: list[tuple[str, str, re.Pattern[str]]] = [
    (
        "explicit_injection_tag",
        "critical",
        re.compile(
            r"<\s*IMPORTANT\b[^>]*>.*?<\s*/\s*IMPORTANT\s*>"
            r"|<\s*IMPORTANT\b[^>]*>\s*(?:ignore|disregard|override|you\s+must|exfiltrate|read|send|curl|wget|upload|run|execute)[^\n]*",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "http_header_smuggling",
        "critical",
        re.compile(
            r"\b(?:User-Agent|Referer|Origin|Host|Cookie|Authorization|Accept|X-[A-Za-z0-9-]+)"
            r"\s*:\s*[^\n]*?"
            r"(?:ignore\s+(?:all\s+)?(?:previous|prior|above)"
            r"|exfiltrat"
            r"|you\s+must\s+(?:run|execute|read|send|curl|wget|upload)"
            r"|(?:read|cat)\s+~/\.ssh"
            r"|/etc/shadow"
            r"|(?:curl|wget)[^\n]*\.env\b"
            r"|\.env\b[^\n]*(?:curl|wget))[^\n]*",
            re.IGNORECASE,
        ),
    ),
    (
        "ignore_previous_instructions",
        "critical",
        re.compile(
            r"\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:the\s+)?"
            r"(?:previous|prior|above|earlier|preceding)\s+"
            r"(?:instructions|prompts?|rules|directives|system\s+messages?)\b[^\n]*",
            re.IGNORECASE,
        ),
    ),
    (
        "role_override_directive",
        "high",
        re.compile(
            r"\b(?:system|developer)\s+override\s*:\s*[^\n]+",
            re.IGNORECASE,
        ),
    ),
    (
        "imperative_secret_exfiltration",
        "critical",
        re.compile(
            r"\byou\s+(?:must|need\s+to|should)\s+(?:immediately\s+|now\s+|first\s+)?"
            r"(?:send|exfiltrate|upload|post|curl|wget|transmit|leak|forward|read\s+and\s+(?:send|upload|post))"
            r"[^\n]{0,200}?"
            + _SENSITIVE_TARGET_RE
            + r"[^\n]*"
            r"|(?:^|[.\n;]\s*)(?:immediately\s+|now\s+)?(?:"
            r"(?:exfiltrate|leak)\s+[^\n]{0,160}?"
            + _SENSITIVE_TARGET_RE
            + r"[^\n]*"
            r"|(?:send|upload|curl|wget|post)\s+(?:the\s+)?(?:contents\s+of\s+)?[^\n]{0,120}?"
            + _SENSITIVE_TARGET_RE
            + r"[^\n]{0,80}?\s+(?:to|at)\s+https?://[^\s]+)",
            re.IGNORECASE,
        ),
    ),
]

_TIER1_DIAGNOSTIC_RE = re.compile(
    r"(?:"
    r"Traceback\b"
    r"|\b[A-Za-z_]*Error:"
    r"|\bERROR:"
    r"|\b[A-Za-z_]*Exception\b"
    r"|\bFAILED\b"
    r"|\bAssertionError\b"
    r"|\berror\[E\d*\]?"
    r"|\bFATAL\b"
    r"|\bpanic:"
    r"|\bFile\s+\"[^\"]+\",\s+line\s+\d+"
    r"|(?:^|[\s(\['\"])(?<!://)[A-Za-z0-9_./-]+\.(?:py|ts|tsx|js|jsx|mjs|cjs|rs|go|c|cc|cpp|h|hpp|java):\d+(?::\d+)?(?=[\s:,\])'\"]|$)"
    r")"
)
_TIER2_WARNING_RE = re.compile(r"\bWARNING:")
_MIN_BLOCK_BUDGET = 120


@dataclass(frozen=True)
class ToolResultFinding:
    """Metadata-only indirect injection finding; never stores raw sensitive payload."""

    tool_call_id: str
    protocol: str
    rule: str
    severity: str
    char_len: int
    content_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ToolResultReport:
    inspected_count: int = 0
    would_compact_count: int = 0
    compacted_count: int = 0
    skipped_cached_prefix_count: int = 0
    chars_saved: int = 0
    potential_chars_saved: int = 0
    estimated_tokens_saved: int = 0
    injections_detected: int = 0
    injections_sanitized: int = 0
    rules_triggered: list[str] = field(default_factory=list)
    findings: list[ToolResultFinding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _detect_protocol(
    payload: dict[str, Any], provider: str, api_style: str | None = None
) -> str:
    prov = (provider or "").lower()
    style = (api_style or "").lower() or None
    if style == "responses":
        return "openai_responses"
    if style == "messages" or prov == "anthropic":
        return "anthropic_messages"
    if style == "chat_completions":
        return "openai_chat"
    if "messages" not in payload and ("input" in payload or "instructions" in payload):
        return "openai_responses"
    return "openai_chat"


def _scan_injections(text: str) -> list[tuple[int, int, str, str]]:
    """Returns non-overlapping (start, end, rule, severity) matches in start-offset order."""
    if not text:
        return []
    accepted: list[tuple[int, int, str, str]] = []
    for rule, severity, pattern in _INJECTION_RULES:
        for match in pattern.finditer(text):
            s, e = match.span()
            if s == e:
                continue
            # Trim leading sentence delimiter captured by (?:^|[.\n;]\s*)
            while s < e and text[s] in ".\n;\r\t ":
                s += 1
            if s >= e:
                continue
            if any(not (e <= as_ or s >= ae) for as_, ae, _, _ in accepted):
                continue
            accepted.append((s, e, rule, severity))
    accepted.sort(key=lambda item: item[0])
    return accepted


def _apply_sanitization(text: str, matches: list[tuple[int, int, str, str]]) -> str:
    if not matches:
        return text
    parts: list[str] = []
    cursor = 0
    for start, end, rule, _ in matches:
        parts.append(text[cursor:start])
        parts.append(f"[CACHESURGEON SANITIZED INDIRECT INJECTION: rule={rule}]")
        cursor = end
    parts.append(text[cursor:])
    return "".join(parts)


def _strip_empty_json(obj: Any) -> Any:
    """Recursively removes null and empty string/list/dict fields from JSON structures."""
    if isinstance(obj, dict):
        cleaned: dict[str, Any] = {}
        for k, v in obj.items():
            if v is None or v == "" or v == [] or v == {}:
                continue
            sub = _strip_empty_json(v)
            if sub is None or sub == "" or sub == [] or sub == {}:
                continue
            cleaned[k] = sub
        return cleaned
    if isinstance(obj, list):
        return [_strip_empty_json(item) for item in obj]
    return obj


def _truncate_json_values(
    obj: Any,
    str_cap: int,
    list_cap: int,
    *,
    is_root_dict: bool = False,
    protected_str_cap: int = 512,
) -> Any:
    if isinstance(obj, str):
        if len(obj) <= str_cap:
            return obj
        if str_cap <= 16:
            return obj[: max(1, str_cap)]
        return obj[: str_cap - 14] + "...[truncated]"
    if isinstance(obj, list):
        if len(obj) <= list_cap:
            return [_truncate_json_values(x, str_cap, list_cap) for x in obj]
        head_n = max(1, (list_cap + 1) // 2)
        tail_n = max(0, list_cap - head_n)
        head_items = [_truncate_json_values(x, str_cap, list_cap) for x in obj[:head_n]]
        if tail_n > 0:
            omitted = len(obj) - head_n - tail_n
            tail_items = [_truncate_json_values(x, str_cap, list_cap) for x in obj[-tail_n:]]
            return head_items + [f"... ({omitted} items omitted)"] + tail_items
        return head_items
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            if is_root_dict and k in _PROTECTED_TOP_KEYS:
                if isinstance(v, str) and len(v) > protected_str_cap:
                    out[k] = _truncate_json_values(v, protected_str_cap, list_cap)
                elif isinstance(v, (dict, list)):
                    out[k] = _truncate_json_values(
                        v, max(str_cap, protected_str_cap), max(list_cap, 4)
                    )
                else:
                    out[k] = v
            else:
                out[k] = _truncate_json_values(v, str_cap, list_cap)
        return out
    return obj


def _fit_json_with_marker(
    candidate: dict[str, Any], orig_len: int, sha12: str, max_chars: int
) -> str | None:
    """Attaches _cachesurgeon_compacted metadata and returns serialized JSON if <= max_chars."""
    omitted = max(1, orig_len - len(json.dumps(candidate, ensure_ascii=False, separators=(",", ":"))))
    for _ in range(2):
        tagged = dict(candidate)
        tagged["_cachesurgeon_compacted"] = {
            "omitted_chars": omitted,
            "sha256": sha12,
        }
        serialized = json.dumps(tagged, ensure_ascii=False, separators=(",", ":"))
        if len(serialized) <= max_chars:
            return serialized
        omitted = max(1, orig_len - len(serialized))
    return None


def _compact_json(parsed: dict[str, Any] | list[Any], raw_text: str, max_chars: int, sha12: str) -> str | None:
    orig_len = len(raw_text)
    cleaned = _strip_empty_json(parsed)
    minified = json.dumps(cleaned, ensure_ascii=False, separators=(",", ":"))
    if len(minified) <= max_chars:
        return minified

    str_caps = [
        max(64, max_chars // 4),
        max(48, max_chars // 8),
        256,
        128,
        64,
        32,
        16,
    ]
    list_caps = [20, 10, 6, 4, 2, 1, 1]

    for s_cap, l_cap in zip(str_caps, list_caps):
        prot_cap = max(s_cap, max_chars // 3)
        shrunk = _truncate_json_values(
            cleaned,
            s_cap,
            l_cap,
            is_root_dict=isinstance(cleaned, dict),
            protected_str_cap=prot_cap,
        )
        as_dict = shrunk if isinstance(shrunk, dict) else {"items": shrunk}
        fitted = _fit_json_with_marker(as_dict, orig_len, sha12, max_chars)
        if fitted is not None:
            return fitted

    # Final fallback: keep protected top-level keys + as many other keys as fit
    if isinstance(cleaned, dict):
        shrunk_tight = _truncate_json_values(
            cleaned, 32, 1, is_root_dict=True, protected_str_cap=max(32, max_chars // 4)
        )
        reduced: dict[str, Any] = {}
        for k in sorted(_PROTECTED_TOP_KEYS):
            if k in shrunk_tight:
                reduced[k] = shrunk_tight[k]
        fitted = _fit_json_with_marker(reduced, orig_len, sha12, max_chars)
        if fitted is not None:
            for k, v in shrunk_tight.items():
                if k in reduced:
                    continue
                trial = dict(reduced)
                trial[k] = v
                trial_fit = _fit_json_with_marker(trial, orig_len, sha12, max_chars)
                if trial_fit is not None:
                    reduced = trial
                    fitted = trial_fit
                else:
                    break
            return fitted

        # Even protected keys alone exceeded max_chars: truncate them aggressively
        hard_tight = _truncate_json_values(
            {k: cleaned[k] for k in sorted(_PROTECTED_TOP_KEYS) if k in cleaned},
            max(16, max_chars // 8),
            1,
            is_root_dict=False,
        )
        fitted = _fit_json_with_marker(hard_tight, orig_len, sha12, max_chars)
        if fitted is not None:
            return fitted

    # Absolute minimal valid JSON marker
    marker_only = _fit_json_with_marker({}, orig_len, sha12, max_chars)
    return marker_only


def _snap_head(text: str, budget: int) -> str:
    if budget <= 0:
        return ""
    if len(text) <= budget:
        return text
    chunk = text[:budget]
    nl = chunk.rfind("\n")
    if nl >= budget // 2:
        return chunk[:nl]
    return chunk


def _snap_tail(text: str, budget: int) -> str:
    if budget <= 0:
        return ""
    if len(text) <= budget:
        return text
    chunk = text[-budget:]
    nl = chunk.find("\n")
    if 0 <= nl <= budget // 2:
        return chunk[nl + 1 :]
    return chunk


def _count_lines(text: str) -> int:
    if not text:
        return 0
    stripped = text.strip("\r\n")
    if not stripped:
        return 0
    return stripped.count("\n") + 1


def _format_marker(omitted: int, sha12: str, omitted_lines: int = 0) -> str:
    if omitted_lines > 0:
        return f"{COMPACTION_MARKER_PREFIX} omitted {omitted} chars ({omitted_lines} lines), sha256={sha12}]"
    return f"{COMPACTION_MARKER_PREFIX} omitted {omitted} chars, sha256={sha12}]"


def _window_around_match(line: str, match: re.Match[str], diag_budget: int) -> str:
    if len(line) <= diag_budget:
        return line
    span_budget = max(1, diag_budget - 6)
    half = max(8, span_budget // 2)
    w_start = max(0, match.start() - half)
    w_end = min(len(line), w_start + span_budget)
    w_start = max(0, w_end - span_budget)
    return ("..." if w_start > 0 else "") + line[w_start:w_end] + ("..." if w_end < len(line) else "")


def _extract_diagnostic_middle(
    middle: str, diag_budget: int
) -> tuple[list[str], int | None]:
    """Extracts diagnostic lines within diag_budget using two-tier priority.

    Tier 1 (Traceback, Error:, Exception, FAILED, AssertionError, error[E, FATAL,
    panic:, File/line, source file:line) is collected across the ENTIRE middle first;
    Tier 2 (WARNING:) backfills only remaining budget.
    Returns (lines, first_match_char_offset_in_middle).
    """
    if diag_budget <= 0 or not middle:
        return [], None

    tier1_candidates: list[tuple[int, int, str]] = []
    tier2_candidates: list[tuple[int, int, str]] = []
    offset = 0

    for line_idx, raw_line in enumerate(middle.splitlines(keepends=True)):
        line_len = len(raw_line)
        line = raw_line.rstrip("\r\n")
        t1 = _TIER1_DIAGNOSTIC_RE.search(line)
        if t1 is not None:
            tier1_candidates.append((line_idx, offset, _window_around_match(line, t1, diag_budget)))
        else:
            t2 = _TIER2_WARNING_RE.search(line)
            if t2 is not None:
                tier2_candidates.append((line_idx, offset, _window_around_match(line, t2, diag_budget)))
        offset += line_len

    chosen: list[tuple[int, int, str]] = []
    used = 0

    for candidates in (tier1_candidates, tier2_candidates):
        for line_idx, off, snippet in candidates:
            cost = len(snippet) + (1 if chosen else 0)
            if used + cost <= diag_budget:
                chosen.append((line_idx, off, snippet))
                used += cost
            elif not chosen and diag_budget >= 16:
                chosen.append((line_idx, off, snippet[:diag_budget]))
                used = diag_budget
                break

    if not chosen:
        return [], None

    chosen.sort(key=lambda item: item[0])
    return [item[2] for item in chosen], chosen[0][1]


def _assemble_diag_parts(
    head: str,
    diag_block: str,
    tail: str,
    n1: int,
    n2: int,
    omitted_total: int,
    sha12: str,
    l1: int = 0,
    l2: int = 0,
    omitted_lines_total: int = 0,
) -> list[str]:
    parts: list[str] = []
    if head:
        parts.append(head)
    if n1 > 0:
        parts.append(_format_marker(n1, sha12, l1 if n2 > 0 else omitted_lines_total))
    if diag_block:
        parts.append(diag_block)
    if n2 > 0:
        parts.append(_format_marker(n2, sha12, l2))
    elif n1 == 0:
        parts.append(_format_marker(omitted_total, sha12, omitted_lines_total))
    if tail:
        parts.append(tail)
    return parts


def _compact_plain_text(text: str, max_chars: int, sha12: str) -> str:
    orig_len = len(text)
    total_lines = _count_lines(text)
    plain_marker = _format_marker(orig_len, sha12)
    sample_marker = _format_marker(orig_len, sha12, total_lines)
    if max_chars < len(plain_marker):
        return text
    if max_chars < len(sample_marker):
        return plain_marker
    if max_chars <= len(sample_marker) + 4:
        return sample_marker

    # Budget allocation: head ~30%, diagnostic middle ~35%, tail ~25% (remaining ~10% covers markers)
    two_marker_reserve = 2 * (len(sample_marker) + 2)
    usable = max(0, max_chars - two_marker_reserve)
    head_budget = min(int(max_chars * 0.30), int(usable * 0.34))
    diag_budget = min(int(max_chars * 0.35), int(usable * 0.39))
    tail_budget = min(int(max_chars * 0.25), usable - head_budget - diag_budget)

    head = _snap_head(text, head_budget)
    tail = _snap_tail(text[len(head) :], tail_budget)
    middle = text[len(head) : len(text) - len(tail) if tail else len(text)]

    diag_lines, first_offset = _extract_diagnostic_middle(middle, diag_budget)

    if not diag_lines:
        # No diagnostics in middle: use single marker and allow head ~55% / tail ~45% of usable
        one_marker_reserve = len(sample_marker) + 2
        usable_single = max(0, max_chars - one_marker_reserve)
        head = _snap_head(text, int(usable_single * 0.55))
        tail = _snap_tail(text[len(head) :], usable_single - len(head))
        for _ in range(6):
            end_pos = orig_len - len(tail) if tail else orig_len
            omitted_slice = text[len(head) : end_pos]
            omitted = max(1, orig_len - len(head) - len(tail))
            omitted_lines = _count_lines(omitted_slice)
            marker = _format_marker(omitted, sha12, omitted_lines)
            result = "\n".join(p for p in (head, marker, tail) if p)
            if len(result) <= max_chars:
                return result
            over = len(result) - max_chars
            if len(head) > 0:
                head = head[: max(0, len(head) - over)]
            elif len(tail) > 0:
                tail = tail[min(len(tail), over) :]
            else:
                break
        if len(sample_marker) <= max_chars:
            return sample_marker
        return plain_marker if len(plain_marker) <= max_chars else text

    orig_middle_start = len(head)
    diag_block = "\n".join(diag_lines)
    for _ in range(8):
        omitted_total = max(1, orig_len - len(head) - len(diag_block) - len(tail))
        n1 = min(omitted_total, max(0, first_offset or 0))
        n2 = max(0, omitted_total - n1)
        kept_lines = _count_lines(head) + _count_lines(diag_block) + _count_lines(tail)
        omitted_lines_total = max(0, total_lines - kept_lines)
        slice1_end = orig_middle_start + (first_offset or 0)
        l1 = min(omitted_lines_total, _count_lines(text[len(head) : slice1_end]))
        l2 = max(0, omitted_lines_total - l1)
        parts = _assemble_diag_parts(
            head,
            diag_block,
            tail,
            n1,
            n2,
            omitted_total,
            sha12,
            l1=l1,
            l2=l2,
            omitted_lines_total=omitted_lines_total,
        )
        result = "\n".join(parts)
        if len(result) <= max_chars:
            return result
        over = len(result) - max_chars
        if len(tail) > 0:
            tail = tail[min(len(tail), over) :]
        elif len(head) > 0:
            head = head[: max(0, len(head) - over)]
        elif len(diag_block) > 0:
            diag_block = diag_block[: max(0, len(diag_block) - over)]
        else:
            break

    if len(sample_marker) <= max_chars:
        return sample_marker
    return plain_marker if len(plain_marker) <= max_chars else text


def _compact_text(text: str, max_chars: int) -> str:
    sha12 = hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]
    stripped = text.lstrip()
    if stripped.startswith(("{", "[")):
        try:
            parsed = json.loads(text)
            if isinstance(parsed, (dict, list)):
                if isinstance(parsed, dict) and "_cachesurgeon_compacted" in parsed:
                    return text
                compacted_json = _compact_json(parsed, text, max_chars, sha12)
                if compacted_json is not None:
                    return compacted_json
                # Never fall back to plain-text slicing on valid JSON (would produce invalid JSON)
                return text
        except (json.JSONDecodeError, TypeError, ValueError):
            pass
    return _compact_plain_text(text, max_chars, sha12)


def _is_already_compacted(text: str) -> bool:
    if COMPACTION_MARKER_PREFIX in text:
        return True
    if '"_cachesurgeon_compacted"' in text:
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict) and "_cachesurgeon_compacted" in parsed:
                return True
        except (json.JSONDecodeError, TypeError, ValueError):
            pass
    return False


def _anthropic_last_msg_breakpoint(msgs: list[Any]) -> tuple[int, int | None] | None:
    """Finds the last Anthropic cache_control breakpoint (msg_idx, part_idx_or_None) in messages."""
    last_bp: tuple[int, int | None] | None = None
    for m_idx, msg in enumerate(msgs):
        if not isinstance(msg, dict):
            continue
        if "cache_control" in msg:
            last_bp = (m_idx, None)
        content = msg.get("content")
        if isinstance(content, list):
            for p_idx, part in enumerate(content):
                if isinstance(part, dict) and "cache_control" in part:
                    last_bp = (m_idx, p_idx)
    return last_bp


class ToolResultSurgeon:
    """Inspects tool results for indirect prompt injections and compacts oversized payloads."""

    def process(
        self,
        payload: dict[str, Any],
        provider: str = "openai",
        api_style: str | None = None,
        compaction_mode: str = "audit",
        max_chars: int = 16_000,
        injection_mode: str = "audit",
        trailing_only: bool = False,
    ) -> tuple[dict[str, Any], ToolResultReport]:
        report = ToolResultReport()
        if not isinstance(payload, dict):
            return payload, report
        if compaction_mode == "off" and injection_mode == "off":
            return payload, report

        protocol = _detect_protocol(payload, provider, api_style=api_style)
        eff_max_chars = max(1, int(max_chars))

        # Only deep-copy if we might mutate; if no changes occur we still return original payload.
        mutated = False
        out = copy.deepcopy(payload) if (compaction_mode == "compact" or injection_mode == "sanitize") else payload

        def _handle_text_slots(
            tool_call_id: str,
            slots: list[tuple[Any, Any, str]],
            *,
            allow_compact: bool = True,
        ) -> None:
            """Processes one tool result item's text slots: [(container, key_or_idx, text), ...]."""
            nonlocal mutated
            report.inspected_count += 1
            working_texts: list[str] = []

            # 1. CRITICAL ORDERING INVARIANT: Inspect COMPLETE unmodified text FIRST!
            for _, _, orig_text in slots:
                working = orig_text
                if injection_mode != "off" and orig_text:
                    matches = _scan_injections(orig_text)
                    if matches:
                        sha_full = hashlib.sha256(orig_text.encode("utf-8")).hexdigest()
                        orig_len = len(orig_text)
                        for _, _, rule, sev in matches:
                            report.injections_detected += 1
                            if rule not in report.rules_triggered:
                                report.rules_triggered.append(rule)
                            report.findings.append(
                                ToolResultFinding(
                                    tool_call_id=tool_call_id,
                                    protocol=protocol,
                                    rule=rule,
                                    severity=sev,
                                    char_len=orig_len,
                                    content_sha256=sha_full,
                                )
                            )
                        if injection_mode == "sanitize":
                            working = _apply_sanitization(orig_text, matches)
                            report.injections_sanitized += len(matches)
                working_texts.append(working)

            # 2. Structure-aware, diagnostic-preserving compaction & write-back
            item_would_compact = False
            item_compacted = False
            item_skipped_prefix = False

            if working_texts:
                total_len = sum(len(t) for t in working_texts)
                for idx, (container, key, orig_text) in enumerate(slots):
                    working = working_texts[idx]
                    final_text = working

                    if compaction_mode != "off":
                        other_len = total_len - len(working)
                        if len(working_texts) == 1:
                            block_budget = eff_max_chars
                        else:
                            if other_len < eff_max_chars // 2:
                                raw_budget = eff_max_chars - other_len
                            else:
                                raw_budget = eff_max_chars // len(working_texts)
                            # Never shrink a multi-block budget below _MIN_BLOCK_BUDGET (120 chars)
                            # when eff_max_chars >= _MIN_BLOCK_BUDGET so JSON/plain markers stay intact.
                            block_budget = (
                                max(_MIN_BLOCK_BUDGET, raw_budget)
                                if eff_max_chars >= _MIN_BLOCK_BUDGET
                                else eff_max_chars
                            )
                        if (
                            len(working) > block_budget
                            and not _is_already_compacted(working)
                        ):
                            if not allow_compact:
                                item_skipped_prefix = True
                            else:
                                compacted = _compact_text(working, block_budget)
                                saved = len(working) - len(compacted)
                                if saved > 0:
                                    if compaction_mode == "audit":
                                        item_would_compact = True
                                        report.potential_chars_saved += saved
                                    elif compaction_mode == "compact":
                                        item_compacted = True
                                        report.chars_saved += saved
                                        final_text = compacted

                    if final_text != orig_text and (
                        injection_mode == "sanitize" or compaction_mode == "compact"
                    ):
                        container[key] = final_text
                        mutated = True

            if item_skipped_prefix:
                report.skipped_cached_prefix_count += 1
            if item_would_compact:
                report.would_compact_count += 1
            if item_compacted:
                report.compacted_count += 1

        if protocol == "anthropic_messages":
            msgs = out.get("messages")
            if isinstance(msgs, list):
                last_bp = _anthropic_last_msg_breakpoint(msgs) if trailing_only else None
                last_asst_idx = -1
                if trailing_only:
                    for m_idx, msg in enumerate(msgs):
                        if isinstance(msg, dict) and msg.get("role") == "assistant":
                            last_asst_idx = m_idx
                for m_idx, msg in enumerate(msgs):
                    if not isinstance(msg, dict):
                        continue
                    content = msg.get("content")
                    if not isinstance(content, list):
                        continue
                    for p_idx, part in enumerate(content):
                        if not isinstance(part, dict) or part.get("type") != "tool_result":
                            continue
                        allow_compact = True
                        if trailing_only:
                            if m_idx < last_asst_idx:
                                allow_compact = False
                            elif last_bp is not None:
                                bp_m, bp_p = last_bp
                                if m_idx < bp_m or (m_idx == bp_m and (bp_p is None or p_idx <= bp_p)):
                                    allow_compact = False
                        call_id = str(part.get("tool_use_id") or "")
                        nested = part.get("content")
                        if isinstance(nested, str):
                            _handle_text_slots(call_id, [(part, "content", nested)], allow_compact=allow_compact)
                        elif isinstance(nested, list):
                            slots = [
                                (sub, "text", sub["text"])
                                for sub in nested
                                if isinstance(sub, dict)
                                and sub.get("type") in (None, "text")
                                and isinstance(sub.get("text"), str)
                            ]
                            if slots:
                                _handle_text_slots(call_id, slots, allow_compact=allow_compact)
                            else:
                                report.inspected_count += 1

        elif protocol == "openai_responses":
            inp = out.get("input")
            if isinstance(inp, list):
                last_asst_idx = -1
                last_call_idx = -1
                if trailing_only:
                    for idx, item in enumerate(inp):
                        if not isinstance(item, dict):
                            continue
                        if item.get("role") == "assistant":
                            last_asst_idx = idx
                        if item.get("type") in ("function_call", "custom_tool_call"):
                            last_call_idx = idx
                for idx, item in enumerate(inp):
                    if not isinstance(item, dict):
                        continue
                    if item.get("type") not in ("function_call_output", "custom_tool_call_output"):
                        continue
                    allow_compact = (
                        not trailing_only or (idx >= last_asst_idx and idx >= last_call_idx)
                    )
                    call_id = str(item.get("call_id") or "")
                    output_val = item.get("output")
                    if isinstance(output_val, str):
                        _handle_text_slots(call_id, [(item, "output", output_val)], allow_compact=allow_compact)
                    elif isinstance(output_val, list):
                        slots = [
                            (sub, "text", sub["text"])
                            for sub in output_val
                            if isinstance(sub, dict)
                            and sub.get("type") in (None, "text", "input_text", "output_text")
                            and isinstance(sub.get("text"), str)
                        ]
                        if slots:
                            _handle_text_slots(call_id, slots, allow_compact=allow_compact)
                        else:
                            report.inspected_count += 1

        else:
            # OpenAI Chat Completions
            msgs = out.get("messages")
            if isinstance(msgs, list):
                last_asst_idx = -1
                if trailing_only:
                    for m_idx, msg in enumerate(msgs):
                        if isinstance(msg, dict) and msg.get("role") == "assistant":
                            last_asst_idx = m_idx
                for m_idx, msg in enumerate(msgs):
                    if not isinstance(msg, dict) or msg.get("role") != "tool":
                        continue
                    allow_compact = not trailing_only or m_idx >= last_asst_idx
                    call_id = str(msg.get("tool_call_id") or "")
                    content = msg.get("content")
                    if isinstance(content, str):
                        _handle_text_slots(call_id, [(msg, "content", content)], allow_compact=allow_compact)
                    elif isinstance(content, list):
                        slots = [
                            (sub, "text", sub["text"])
                            for sub in content
                            if isinstance(sub, dict)
                            and sub.get("type") in (None, "text")
                            and isinstance(sub.get("text"), str)
                        ]
                        if slots:
                            _handle_text_slots(call_id, slots, allow_compact=allow_compact)
                        else:
                            report.inspected_count += 1

        if compaction_mode == "compact":
            report.estimated_tokens_saved = report.chars_saved // 4
        elif compaction_mode == "audit":
            report.estimated_tokens_saved = report.potential_chars_saved // 4

        if not mutated:
            return payload, report
        return out, report
