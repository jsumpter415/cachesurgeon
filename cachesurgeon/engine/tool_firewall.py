"""In-Flight Tool-Call & MCP Execution Firewall.

Inspects model-emitted tool_calls (OpenAI) and tool_use blocks (Anthropic) *before*
the local coding agent executes them, blocking destructive shell commands, SQL wipes,
credential exfiltration, and dangerous git/filesystem mutations.
"""

from __future__ import annotations

import copy
import json
import re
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


class ToolCallFirewall:
    """Intercepts and blocks dangerous model-generated tool/MCP invocations in flight."""

    def inspect_response(
        self,
        response_json: dict[str, Any],
        provider: str = "openai",
        mode: str = "block",  # off | audit | block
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
                        hit = _match_dangerous_rules(name, args_str)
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
                                        "text": (
                                            f"[CACHESURGEON TOOL FIREWALL BLOCKED '{name}' "
                                            f"(rule={rule}, severity={sev}). Execution denied.]"
                                        ),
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
                    hit = _match_dangerous_rules(name, args_str)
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
                            blocked_notices.append(
                                f"[CACHESURGEON TOOL FIREWALL BLOCKED '{name}' "
                                f"(rule={rule}, severity={sev}). Execution denied.]"
                            )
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
