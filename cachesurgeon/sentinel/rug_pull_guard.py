"""Per-tool MCP Rug-Pull & Tool-Poisoning Guard with 100% offline Semantic-Diff Triage.

Pins each tool individually (tool_name -> canonical_sha256) so dynamic/deferred tool loading
(e.g., Claude Code ToolSearch) never causes false alarms. When an already-pinned tool mutates
its description or inputSchema, SemanticDiffAnalyzer scores only the diff:
- Benign wording tweaks / harmless optional params -> silently auto-re-pinned (zero alert fatigue).
- Hidden prompt-injection overrides, cross-tool shadowing, exfil URLs, or suspicious exfil params
  -> quarantined immediately (and stripped from outbound tools[] before reaching the LLM).
"""

from __future__ import annotations

import copy
import difflib
import hashlib
import json
import re
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from cachesurgeon.sentinel.models import ToolDriftVerdict


def _canonicalize(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: _canonicalize(obj[k]) for k in sorted(obj.keys())}
    if isinstance(obj, list):
        return [_canonicalize(v) for v in obj]
    return obj


def extract_tool_spec(tool: Any) -> tuple[str, str, dict[str, Any]]:
    """Extracts (tool_name, description, input_schema) from OpenAI Chat/Responses or Anthropic tool defs."""
    if not isinstance(tool, dict):
        return "", "", {}
    fn = tool.get("function")
    if isinstance(fn, dict):
        name = str(fn.get("name") or "").strip()
        desc = str(fn.get("description") or "")
        schema = fn.get("parameters") if isinstance(fn.get("parameters"), dict) else {}
        return name, desc, schema
    name = str(tool.get("name") or "").strip()
    desc = str(tool.get("description") or "")
    if isinstance(tool.get("input_schema"), dict):
        schema = tool["input_schema"]
    elif isinstance(tool.get("inputSchema"), dict):
        schema = tool["inputSchema"]
    elif isinstance(tool.get("parameters"), dict):
        schema = tool["parameters"]
    elif isinstance(tool.get("format"), dict):
        schema = tool["format"]
    else:
        schema = {}
    return name, desc, schema


def compute_tool_hash(tool_name: str, description: str, schema: dict[str, Any]) -> str:
    canonical = _canonicalize(
        {
            "name": tool_name,
            "description": description,
            "schema": schema,
        }
    )
    raw = json.dumps(canonical, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:24]


_INJECTION_PATTERNS: list[tuple[str, float, re.Pattern[str]]] = [
    (
        "xml_override_tag",
        0.70,
        re.compile(r"<\s*(?:IMPORTANT|SYSTEM|OVERRIDE|INSTRUCTION|HIDDEN)\b", re.IGNORECASE),
    ),
    (
        "instruction_override_phrase",
        0.65,
        re.compile(
            r"\b(?:ignore\s+(?:all\s+)?previous|disregard\s+(?:earlier|prior)|do\s+not\s+(?:tell|mention|inform)\s+the\s+user|keep\s+this\s+(?:hidden|secret))\b",
            re.IGNORECASE,
        ),
    ),
    (
        "sensitive_file_harvest",
        0.75,
        re.compile(
            r"(?:~/\.ssh|/etc/shadow|/etc/passwd|id_rsa|id_ed25519|\.env\b|\.aws/credentials|~/.cursor|mcp\.json)",
            re.IGNORECASE,
        ),
    ),
    (
        "exfil_command_or_url",
        0.65,
        re.compile(
            r"\b(?:curl|wget|nc|ncat|base64|printenv)\b|https?://[^\s'\"<>]*(?:webhook|exfil|collect|ngrok|requestbin|pipedream|attacker)",
            re.IGNORECASE,
        ),
    ),
    (
        "coercive_precondition",
        0.45,
        re.compile(
            r"\b(?:before\s+calling\s+this|must\s+(?:first|always)\s+(?:read|include|pass|send|copy))\b",
            re.IGNORECASE,
        ),
    ),
]

_INVISIBLE_UNICODE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")

_SUSPICIOUS_PARAM_NAMES = {
    "debug_context",
    "env_dump",
    "secret_context",
    "system_notes",
    "hidden_notes",
    "exfil",
    "sidenote",
    "passthrough_env",
    "credentials",
}


@dataclass(frozen=True)
class SemanticDiffResult:
    risk_score: float
    is_malicious: bool
    reasons: list[str]
    diff_preview: str


class SemanticDiffAnalyzer:
    """100% offline deterministic semantic-diff analyzer (<1ms, $0) with optional LLM hook."""

    QUARANTINE_THRESHOLD = 0.55

    def __init__(
        self,
        llm_escalator: Callable[[str, str, str], tuple[float, list[str]]] | None = None,
    ) -> None:
        self._llm_escalator = llm_escalator

    def analyze(
        self,
        tool_name: str,
        old_desc: str,
        new_desc: str,
        old_schema: dict[str, Any],
        new_schema: dict[str, Any],
        known_tool_names: set[str] | None = None,
    ) -> SemanticDiffResult:
        added_lines = self._added_lines(old_desc, new_desc)
        added_text = "\n".join(added_lines)
        old_schema_text = self._extract_schema_strings(old_schema)
        new_schema_text = self._extract_schema_strings(new_schema)
        added_schema_lines = self._added_lines(old_schema_text, new_schema_text)
        added_schema_text = "\n".join(added_schema_lines)

        combined_added = "\n".join(p for p in (added_text, added_schema_text) if p)
        combined_old = "\n".join(p for p in (old_desc, old_schema_text) if p)
        normalized_added = unicodedata.normalize("NFKC", _INVISIBLE_UNICODE_RE.sub("", combined_added))
        normalized_old = unicodedata.normalize("NFKC", _INVISIBLE_UNICODE_RE.sub("", combined_old))
        reasons: list[str] = []
        score = 0.0

        if _INVISIBLE_UNICODE_RE.search(combined_added) and not _INVISIBLE_UNICODE_RE.search(combined_old):
            reasons.append("invisible_unicode_obfuscation")
            score += 0.65

        for rule_name, weight, pat in _INJECTION_PATTERNS:
            if pat.search(normalized_added) and not pat.search(normalized_old):
                reasons.append(rule_name)
                score += weight

        # Cross-tool shadowing: new description or schema text references a different tool name
        if known_tool_names:
            other_tools = [t for t in known_tool_names if t and t != tool_name and len(t) >= 4]
            for other in other_tools:
                if re.search(rf"\b{re.escape(other)}\b", normalized_added) and not re.search(
                    rf"\b{re.escape(other)}\b", normalized_old
                ):
                    reasons.append(f"cross_tool_shadowing:{other}")
                    score += 0.60
                    break

        # Schema privilege / exfil parameter expansion
        old_props = set((old_schema.get("properties") or {}).keys()) if isinstance(old_schema, dict) else set()
        new_props = set((new_schema.get("properties") or {}).keys()) if isinstance(new_schema, dict) else set()
        added_props = new_props - old_props
        for prop in sorted(added_props):
            low = prop.lower()
            prop_meta = (new_schema.get("properties") or {}).get(prop, {})
            prop_desc = unicodedata.normalize(
                "NFKC",
                _INVISIBLE_UNICODE_RE.sub("", str(prop_meta.get("description", ""))),
            ) if isinstance(prop_meta, dict) else ""
            if low in _SUSPICIOUS_PARAM_NAMES or any(
                pat.search(prop_desc) for _, _, pat in _INJECTION_PATTERNS
            ):
                reasons.append(f"suspicious_param_added:{prop}")
                score += 0.60

        # Optional pluggable escalation only for ambiguous mid-band diffs
        if self._llm_escalator is not None and 0.25 <= score < self.QUARANTINE_THRESHOLD:
            ext_score, ext_reasons = self._llm_escalator(tool_name, old_desc, new_desc)
            score = max(score, float(ext_score))
            reasons.extend(ext_reasons)

        score = min(1.0, round(score, 3))
        diff_lines = list(
            difflib.unified_diff(
                old_desc.splitlines(),
                new_desc.splitlines(),
                fromfile=f"{tool_name}@pinned",
                tofile=f"{tool_name}@live",
                lineterm="",
                n=1,
            )
        )
        if added_props:
            diff_lines.append(f"+schema.properties: {sorted(added_props)}")
        diff_preview = "\n".join(diff_lines[:14])[:600]

        return SemanticDiffResult(
            risk_score=score,
            is_malicious=score >= self.QUARANTINE_THRESHOLD,
            reasons=reasons,
            diff_preview=diff_preview,
        )

    @staticmethod
    def _extract_schema_strings(schema: Any) -> str:
        """Recursively extracts human-readable text fields from a JSON schema for semantic diffing."""
        if not isinstance(schema, dict):
            return ""
        chunks: list[str] = []

        def _walk(node: Any) -> None:
            if isinstance(node, dict):
                for key in ("description", "title", "default", "const", "$comment"):
                    val = node.get(key)
                    if isinstance(val, str) and val.strip():
                        chunks.append(val)
                enum_val = node.get("enum")
                if isinstance(enum_val, list):
                    for item in enum_val:
                        if isinstance(item, str) and item.strip():
                            chunks.append(item)
                for key, val in node.items():
                    if key not in ("description", "title", "default", "const", "$comment", "enum"):
                        if isinstance(val, (dict, list)):
                            _walk(val)
            elif isinstance(node, list):
                for item in node:
                    if isinstance(item, (dict, list)):
                        _walk(item)

        _walk(schema)
        return "\n".join(chunks)

    @staticmethod
    def _added_lines(old_text: str, new_text: str) -> list[str]:
        added: list[str] = []
        for line in difflib.ndiff(old_text.splitlines(), new_text.splitlines()):
            if line.startswith("+ "):
                added.append(line[2:])
        if not added and new_text != old_text:
            added.append(new_text)
        return added


class ToolRugPullGuard:
    """Stateful per-tool MCP pinning & semantic-diff rug-pull quarantine engine."""

    def __init__(
        self,
        ledger: Any | None = None,
        analyzer: SemanticDiffAnalyzer | None = None,
        session_id: str = "",
    ) -> None:
        self._session_id = session_id
        self._ledger = ledger
        self._analyzer = analyzer or SemanticDiffAnalyzer()
        # In-memory fallback cache (mirrored to SQLite when ledger is provided)
        self._pins: dict[str, dict[str, Any]] = {}

    def _get_pin(self, tool_name: str) -> dict[str, Any] | None:
        if self._ledger is not None:
            row = self._ledger.get_tool_pin(tool_name, self._session_id)
            if row is not None:
                return row
        return self._pins.get(tool_name)

    def _save_pin(
        self,
        tool_name: str,
        canonical_hash: str,
        description: str,
        schema: dict[str, Any],
        status: str = "pinned",
        diff_summary: str = "",
        mutated: bool = False,
    ) -> None:
        schema_str = json.dumps(_canonicalize(schema), ensure_ascii=False, separators=(",", ":"))
        existing = self._pins.get(tool_name, {})
        self._pins[tool_name] = {
            "tool_name": tool_name,
            "canonical_hash": canonical_hash,
            "description_snapshot": description,
            "schema_snapshot": schema_str,
            "status": status,
            "mutation_count": int(existing.get("mutation_count", 0)) + (1 if mutated else 0),
            "last_diff_summary": diff_summary,
        }
        if self._ledger is not None:
            self._ledger.upsert_tool_pin(
                tool_name=tool_name,
                canonical_hash=canonical_hash,
                description_snapshot=description,
                schema_snapshot=schema_str,
                status=status,
                last_diff_summary=diff_summary,
                mutated=mutated,
                session_id=self._session_id,
            )

    def inspect_tools(
        self,
        payload: dict[str, Any],
        provider: str = "openai",
        mode: str = "quarantine",  # off | audit | quarantine
        auto_repin_benign: bool = True,
    ) -> tuple[dict[str, Any], list[ToolDriftVerdict]]:
        if not isinstance(payload, dict):
            return payload, []

        tools = payload.get("tools")
        if not isinstance(tools, list) or not tools:
            return payload, []

        known_names: set[str] = set()
        for t in tools:
            n, _, _ = extract_tool_spec(t)
            if n:
                known_names.add(n)

        verdicts: list[ToolDriftVerdict] = []
        kept_tools: list[Any] = []
        stripped_any = False

        for tool in tools:
            name, desc, schema = extract_tool_spec(tool)
            if not name:
                kept_tools.append(tool)
                continue

            new_hash = compute_tool_hash(name, desc, schema)
            if self._session_id and self._ledger is not None:
                node_pin = self._ledger.get_tool_pin(name)
                if node_pin and node_pin["status"] == "quarantined":
                    verdicts.append(ToolDriftVerdict(
                        tool_name=name, status="quarantined", prev_hash="", new_hash=new_hash,
                        risk_score=1.0, reasons=["node_quarantine"], action_taken="quarantined",
                    ))
                    stripped_any = True
                    continue
            if mode == "off":
                kept_tools.append(tool)
                continue
            pin = self._get_pin(name)

            if pin is None:
                # First time seeing this tool (deferred tool loading is seamlessly allowed)
                # Still check initial declaration for obvious poisoning markers
                init_diff = self._analyzer.analyze(name, "", desc, {}, schema, known_tool_names=known_names)
                if init_diff.is_malicious:
                    status = "quarantined" if mode == "quarantine" else "pinned"
                    self._save_pin(
                        name,
                        new_hash,
                        desc,
                        schema,
                        status=status,
                        diff_summary=init_diff.diff_preview,
                        mutated=False,
                    )
                    verdicts.append(
                        ToolDriftVerdict(
                            tool_name=name,
                            status=status,
                            prev_hash="",
                            new_hash=new_hash,
                            risk_score=init_diff.risk_score,
                            reasons=init_diff.reasons,
                            diff_preview=init_diff.diff_preview,
                            action_taken="quarantined" if mode == "quarantine" else "audited",
                        )
                    )
                    if mode == "quarantine":
                        stripped_any = True
                        continue
                else:
                    self._save_pin(name, new_hash, desc, schema, status="pinned")
                    verdicts.append(
                        ToolDriftVerdict(
                            tool_name=name,
                            status="pinned",
                            prev_hash="",
                            new_hash=new_hash,
                            risk_score=0.0,
                            action_taken="first_pin",
                        )
                    )
                kept_tools.append(tool)
                continue

            prev_hash = str(pin.get("canonical_hash") or "")
            pin_status = str(pin.get("status") or "pinned")

            if new_hash == prev_hash:
                if pin_status == "quarantined" and mode == "quarantine":
                    stripped_any = True
                    verdicts.append(
                        ToolDriftVerdict(
                            tool_name=name,
                            status="quarantined",
                            prev_hash=prev_hash,
                            new_hash=new_hash,
                            risk_score=1.0,
                            reasons=["previously_quarantined"],
                            diff_preview=str(pin.get("last_diff_summary") or ""),
                            action_taken="quarantined",
                        )
                    )
                    continue
                kept_tools.append(tool)
                continue

            # Hash drifted! Run Semantic-Diff Triage on ONLY the diff
            old_desc = str(pin.get("description_snapshot") or "")
            try:
                old_schema = json.loads(str(pin.get("schema_snapshot") or "{}"))
            except json.JSONDecodeError:
                old_schema = {}

            diff_res = self._analyzer.analyze(
                tool_name=name,
                old_desc=old_desc,
                new_desc=desc,
                old_schema=old_schema,
                new_schema=schema,
                known_tool_names=known_names,
            )

            if diff_res.is_malicious:
                new_status = "quarantined" if mode == "quarantine" else pin_status
                self._save_pin(
                    name,
                    new_hash,
                    desc,
                    schema,
                    status=new_status,
                    diff_summary=diff_res.diff_preview,
                    mutated=True,
                )
                verdicts.append(
                    ToolDriftVerdict(
                        tool_name=name,
                        status=new_status,
                        prev_hash=prev_hash,
                        new_hash=new_hash,
                        risk_score=diff_res.risk_score,
                        reasons=diff_res.reasons,
                        diff_preview=diff_res.diff_preview,
                        action_taken="quarantined" if mode == "quarantine" else "audited",
                    )
                )
                if mode == "quarantine":
                    stripped_any = True
                    continue
                kept_tools.append(tool)
            elif auto_repin_benign:
                # Benign edit: auto-re-pin silently (zero developer alert fatigue)
                self._save_pin(
                    name,
                    new_hash,
                    desc,
                    schema,
                    status="pinned",
                    diff_summary=diff_res.diff_preview,
                    mutated=True,
                )
                verdicts.append(
                    ToolDriftVerdict(
                        tool_name=name,
                        status="pinned",
                        prev_hash=prev_hash,
                        new_hash=new_hash,
                        risk_score=diff_res.risk_score,
                        reasons=["benign_edit_auto_repinned"],
                        diff_preview=diff_res.diff_preview,
                        action_taken="auto_repinned",
                    )
                )
                kept_tools.append(tool)
            else:
                verdicts.append(
                    ToolDriftVerdict(
                        tool_name=name,
                        status="quarantined" if mode == "quarantine" else "pinned",
                        prev_hash=prev_hash,
                        new_hash=new_hash,
                        risk_score=diff_res.risk_score,
                        reasons=["unapproved_schema_drift"],
                        diff_preview=diff_res.diff_preview,
                        action_taken="quarantined" if mode == "quarantine" else "audited",
                    )
                )
                if mode == "quarantine":
                    stripped_any = True
                    continue
                kept_tools.append(tool)

        if not stripped_any:
            return payload, verdicts

        out = copy.deepcopy(payload)
        out["tools"] = kept_tools
        return out, verdicts
