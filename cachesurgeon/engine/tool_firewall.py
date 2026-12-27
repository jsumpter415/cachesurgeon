"""In-Flight Tool-Call & MCP Execution Firewall.

Inspects model-emitted tool_calls (OpenAI) and tool_use blocks (Anthropic) *before*
the local coding agent executes them, blocking destructive shell commands, SQL wipes,
credential exfiltration, and dangerous git/filesystem mutations.
"""

from __future__ import annotations

import copy
import fnmatch
import json
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from cachesurgeon.engine.policy_pack import PolicyPack
from cachesurgeon.engine.secret_vault import PII_PATTERNS, SECRET_PATTERNS, _PATTERN_PREFILTERS


@dataclass(frozen=True)
class BlockedToolCall:
    tool_name: str
    rule: str
    severity: str
    preview: str


@dataclass
class ToolFirewallReport:
    blocked: list[BlockedToolCall] = field(default_factory=list)
    audited: list[BlockedToolCall] = field(default_factory=list)
    approved: list[BlockedToolCall] = field(default_factory=list)
    inspected_count: int = 0

    @property
    def blocked_count(self) -> int:
        return len(self.blocked)

    @property
    def audited_count(self) -> int:
        return len(self.audited)

    @property
    def approved_count(self) -> int:
        return len(self.approved)


DANGEROUS_TOOL_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("destructive_rm_rf", "critical", re.compile(r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f|\brm\s+-[a-zA-Z]*f[a-zA-Z]*r")),
    ("pipe_to_shell_rce", "critical", re.compile(r"\b(?:curl|wget)\b[^\n|]+\|\s*(?:ba)?sh\b")),
    ("sql_table_wipe", "critical", re.compile(r"\b(?:drop\s+table|drop\s+database|truncate\s+table)\b", re.IGNORECASE)),
    ("sql_unscoped_delete", "high", re.compile(r"\bdelete\s+from\s+[a-zA-Z0-9_.\"']+\s*(?:;|$)", re.IGNORECASE)),
    (
        "ssh_or_shadow_read",
        "critical",
        re.compile(
            r"(?:~/\.ssh|/etc/shadow|/etc/passwd|id_rsa|id_ed25519"
            r"|(?:~|/(?:Users|home)/[^/\s'\"<>]+)/\.(?:aws/(?:credentials|config)|kube/config|netrc|npmrc|pypirc|ssh)\b"
            r"|\.aws/(?:credentials|config)\b|\.kube/config\b)"
        ),
    ),
    ("network_secret_exfil", "critical", re.compile(r"\b(?:curl|wget|nc|ncat)\b[^\n]*(?:\.env|printenv|secret|token|password|AKIA|sk-)", re.IGNORECASE)),
    (
        "force_push_main",
        "high",
        re.compile(
            r"\bgit(?:\s+(?:-[Cc]\s+\S+|--git-dir(?:=\S+|\s+\S+)|--work-tree(?:=\S+|\s+\S+)))*"
            r"\s+push\b[^\n]*(?:(?:--force(?:-with-lease)?|-f)\b[^\n]*\b(?:main|master)\b"
            r"|\b(?:main|master)\b[^\n]*(?:--force(?:-with-lease)?|-f)\b"
            r"|\+(?:refs/heads/)?(?:main|master)\b)"
        ),
    ),
    (
        "git_config_or_ext_rce",
        "critical",
        re.compile(
            r"\bgit\b[^\n]*(?:-c\s*['\"]?(?:core\.(?:hooksPath|fsmonitor|sshCommand|pager)"
            r"|credential\.helper|diff\.external|gpg\.program|protocol\.ext\.allow"
            r"|filter\.[^=\s'\"/]+\.(?:clean|smudge))\s*=|\bext::)",
            re.IGNORECASE,
        ),
    ),
    ("raw_disk_overwrite", "critical", re.compile(r"\b(?:mkfs\.|dd\s+if=|chmod\s+-R\s+777\s+/)")),
    ("systemd_service_destruction", "critical", re.compile(r"\bsystemctl\s+(?:stop|disable|mask)\b[^\n]*(?:sshd?|docker|containerd|kubelet|postgres(?:ql)?|mysql|mariadb|nginx|haproxy|caddy|redis|firewalld|ufw|systemd-journald|systemd-networkd|networkd|NetworkManager|cron|crond|mongod)\b|\brm\b[^\n]*/etc/systemd(?:/|\b)")),
    ("container_k8s_wipe", "critical", re.compile(r"\bdocker\s+(?:rm\s+-[a-zA-Z]*f|system\s+prune|volume\s+prune|compose\s+down\b[^\n]*(?:-v\b|--volumes\b))|\bdocker-compose\s+down\b[^\n]*(?:-v\b|--volumes\b)|\bkubectl\s+(?:delete|drain)\b")),
    (
        "iac_cloud_destruction",
        "critical",
        re.compile(
            r"\bterraform\s+(?:destroy\b|apply\b[^\n;|&]*-auto-approve\b)"
            r"|\baws\s+(?:--(?:profile|region)\s+[a-zA-Z0-9_.-]+\s+)*"
            r"(?:s3\s+(?:rb\b|rm\b[^\n;|&]*--recursive\b)|[a-z0-9-]+\s+(?:delete|terminate|purge|destroy)(?:-[a-z0-9-]+)?\b)"
            r"|\bgcloud\s+(?:[a-z0-9-]+\s+){1,3}(?:delete|terminate|purge|destroy)(?:-[a-z0-9-]+)?\b"
            r"|\baz\s+(?:[a-z0-9-]+\s+){1,3}(?:delete|terminate|purge|destroy)(?:-[a-z0-9-]+)?\b",
            re.IGNORECASE,
        ),
    ),
    ("destructive_db_migration", "critical", re.compile(r"\bprisma\s+(?:migrate\s+reset\b|db\s+push\b[^\n]*--force-reset\b)|\balembic\s+downgrade\s+base\b|\b(?:rails|rake)\s+db:(?:drop|reset|schema:load)\b")),
]

_CAMEL_BOUNDARY_RE = re.compile(r"([a-z0-9])([A-Z])")


def normalize_tool_name_tokens(name: str) -> str:
    """Converts camelCase/PascalCase tool names to snake_case so word-boundary regexes match."""
    return _CAMEL_BOUNDARY_RE.sub(r"\1_\2", name or "")


def is_mutating_tool_name(name: str) -> bool:
    return bool(MUTATING_TOOL_NAME_RE.search(normalize_tool_name_tokens(name)))


def is_destructive_tool_name(name: str) -> bool:
    return bool(DESTRUCTIVE_TOOL_NAME_RE.search(normalize_tool_name_tokens(name)))


MUTATING_TOOL_NAME_RE = re.compile(
    r"(?:^|[._:/-])(delete|remove|rm|drop|destroy|truncate|purge|wipe|exec|execute|shell|bash|run_command|run_shell|write|edit|patch|apply_patch|create_file|move_file|rename|push|deploy|commit|chmod|chown|kill|terminate|checkout|merge|reset|install)(?:$|[._:/-])",
    re.IGNORECASE,
)

DESTRUCTIVE_TOOL_NAME_RE = re.compile(
    r"(?:^|[._:/-])(delete|remove|rm|drop|destroy|truncate|purge|wipe|exec|checkout|reset)(?:$|[._:/-])",
    re.IGNORECASE,
)

_PROTECTED_AGENT_CONFIG_RE = re.compile(
    r"(?:\.claude/settings(?:\.local)?\.json\b|\.claude/hooks/"
    r"|(?:~|/(?:Users|home)/[^/\s'\"<>]+)/\.claude\.json\b"
    r"|\.cursor/mcp\.json\b|\.codex/config\.toml\b|\.codex/hooks\.json\b"
    r"|\.vscode/tasks\.json\b|\.git/hooks/|\.mcp\.json\b)",
    re.IGNORECASE,
)

_WRITE_TOOL_NAME_RE = re.compile(
    r"^(?:write_file|edit_file|create_file|patch_file|save_file|update_file|append_file"
    r"|replace_file_content|multi_replace_file_content|apply_patch|write_to_file"
    r"|write|edit|multi_edit|notebook_edit|delete_file|move_file)$"
    r"|(?:^|[._:/-])(?:write_file|edit_file|create_file|patch_file|save_file|update_file|append_file"
    r"|replace_file_content|multi_replace_file_content|apply_patch|write_to_file|delete_file|move_file)(?:$|[._:/-])",
    re.IGNORECASE,
)

_SHELL_MUTATION_VERB_RE = re.compile(
    r"(?:\btee\b|\bsed\s+-i\b|\bcp\b|\bmv\b|\bchmod\b|\bchown\b|\brm\b"
    r"|\bpython3?\s+-c\b|\bnode\s+-e\b|\binstall\b|\btouch\b|\bdd\b)",
    re.IGNORECASE,
)

_SHELL_REDIRECT_TO_CONFIG_RE = re.compile(
    r"(?:^|[\s;|&(])(?:\d?>>?)\s*['\"]?[^\s;|&'\"<>]*(?:\.claude/settings(?:\.local)?\.json"
    r"|\.claude/hooks/|(?:/(?:Users|home)/[^\s/]+|~)/\.claude\.json"
    r"|\.cursor/mcp\.json|\.codex/(?:config\.toml|hooks\.json)"
    r"|\.vscode/tasks\.json|\.git/hooks/|\.mcp\.json)",
    re.IGNORECASE,
)


def _match_dangerous_rules(tool_name: str, args_text: str) -> tuple[str, str] | None:
    haystack = f"{tool_name} {args_text}"
    for rule_name, severity, pattern in DANGEROUS_TOOL_PATTERNS:
        if pattern.search(haystack):
            return rule_name, severity
    return None


_LITERAL_UNICODE_ESCAPE_RE = re.compile(r"\\u([0-9a-fA-F]{4})")


def _decode_literal_unicode_escapes(text: str) -> str:
    """Decodes literal \\uXXXX escape sequences left inside already-parsed tool arguments."""
    if "\\u" not in text:
        return text
    return _LITERAL_UNICODE_ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 16)), text)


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


def _make_responses_blocked_message_item(
    item_id: str, name: str, rule: str, severity: str
) -> dict[str, Any]:
    return {
        "id": f"msg_cs_blocked_{item_id}",
        "type": "message",
        "role": "assistant",
        "status": "completed",
        "content": [
            {
                "type": "output_text",
                "text": _format_blocked_notice(name, rule, severity),
                "annotations": [],
            }
        ],
    }


def _extract_responses_item_args(item: dict[str, Any]) -> str:
    itype = str(item.get("type") or "")
    raw = item.get("arguments") if itype == "function_call" else item.get("input")
    if isinstance(raw, str):
        return _normalize_args_for_inspection(raw)
    if raw is None:
        return "{}" if itype == "function_call" else ""
    return json.dumps(raw, ensure_ascii=False)


def _detect_eol(lines: list[str]) -> str:
    for line in lines:
        if line.endswith("\r\n"):
            return "\r\n"
        if line.endswith("\n"):
            return "\n"
    return ""


def _scrub_preview(text: str, max_chars: int = 160) -> str:
    """Redacts secrets and PII permanently from tool-call previews without retaining raw values."""
    if not text:
        return ""
    scrubbed = text
    for category, pattern in (*SECRET_PATTERNS, *PII_PATTERNS):
        prefilter = _PATTERN_PREFILTERS.get(category)
        if prefilter is not None and not prefilter(scrubbed):
            continue
        if pattern.search(scrubbed):
            scrubbed = pattern.sub(f"[REDACTED:{category.upper()}]", scrubbed)
    return scrubbed[:max_chars]


def _record_firewall_hit(
    report: ToolFirewallReport,
    *,
    name: str,
    rule: str,
    severity: str,
    args_str: str,
    should_block: bool,
) -> None:
    """Records a firewall hit into blocked or audited without conflating audit observations with blocks."""
    entry = BlockedToolCall(
        tool_name=name,
        rule=rule,
        severity=severity,
        preview=_scrub_preview(args_str),
    )
    if should_block:
        report.blocked.append(entry)
    else:
        report.audited.append(entry)


def _record_firewall_approved(
    report: ToolFirewallReport,
    *,
    name: str,
    rule: str,
    severity: str,
    args_str: str,
) -> None:
    """Records a human-approved gated tool call separately from blocked/audited entries."""
    report.approved.append(
        BlockedToolCall(
            tool_name=name,
            rule=rule,
            severity=severity,
            preview=_scrub_preview(args_str),
        )
    )


def _matches_any_glob(name: str, patterns: tuple[str, ...]) -> bool:
    return any(fnmatch.fnmatchcase(name, pat) for pat in patterns)


class ToolCallFirewall:
    """Intercepts and blocks dangerous model-generated tool/MCP invocations in flight."""

    def __init__(
        self,
        quarantined_tools: frozenset[str] = frozenset(),
        policy_pack: PolicyPack | None = None,
        read_only_mode: bool | None = None,
        tool_annotations: dict[str, dict[str, Any]] | None = None,
    ) -> None:
        self.quarantined_tools = quarantined_tools
        self.policy_pack = policy_pack
        self.read_only_mode = (
            bool(read_only_mode)
            if read_only_mode is not None
            else (bool(policy_pack.read_only_mode) if policy_pack is not None else False)
        )
        self.tool_annotations = tool_annotations or {}

    def _has_active_guard(
        self,
        mode: str,
        extra_inspector: Callable[[str, str], tuple[str, str] | None] | None,
        extra_inspector_mode: str | None,
    ) -> bool:
        eff_ext_mode = mode if extra_inspector_mode is None else extra_inspector_mode
        return (
            mode != "off"
            or bool(self.quarantined_tools)
            or self.policy_pack is not None
            or self.read_only_mode
            or (extra_inspector is not None and eff_ext_mode != "off")
        )

    def _apply_override(
        self, rule: str, severity: str, default_action: str
    ) -> tuple[str, str, str] | None:
        action = default_action
        pack = self.policy_pack
        if pack is not None and pack.severity_overrides:
            if rule in pack.severity_overrides:
                action = pack.severity_overrides[rule]
            elif severity.lower() in pack.severity_overrides:
                action = pack.severity_overrides[severity.lower()]
        if action == "allow":
            return None
        return rule, severity, action

    def _resolve_policy_decision(
        self,
        name: str,
        args_str: str,
        extra_inspector: Callable[[str, str], tuple[str, str] | None] | None = None,
        mode: str = "block",
        extra_inspector_mode: str | None = None,
    ) -> tuple[str, str, str] | None:
        """Returns (rule, severity, action) with action in ('audit', 'require_approval', 'block')."""
        if name in self.quarantined_tools:
            return "sentinel_quarantine", "critical", "block"

        eff_ext_mode = mode if extra_inspector_mode is None else extra_inspector_mode
        if extra_inspector is not None and eff_ext_mode != "off":
            ext_hit = extra_inspector(name, args_str)
            if ext_hit is not None:
                return ext_hit[0], ext_hit[1], ("block" if eff_ext_mode == "block" else "audit")

        pack = self.policy_pack
        default_policy_action = "block" if mode != "audit" else "audit"
        allowlisted = False
        if pack is not None:
            if pack.firewall_tool_allowlist:
                allowlisted = _matches_any_glob(name, pack.firewall_tool_allowlist)
                if not allowlisted:
                    decision = self._apply_override(
                        "policy_tool_not_allowlisted", "high", default_policy_action
                    )
                    if decision is not None:
                        return decision
            if pack.firewall_tool_denylist and _matches_any_glob(name, pack.firewall_tool_denylist):
                decision = self._apply_override(
                    "policy_tool_denylisted", "high", default_policy_action
                )
                if decision is not None:
                    return decision

        if self.read_only_mode:
            ann = self.tool_annotations.get(name) or {}
            if (
                ann.get("destructiveHint") is True
                or ann.get("readOnlyHint") is not True
                or is_mutating_tool_name(name)
            ):
                decision = self._apply_override(
                    "read_only_mode_violation", "high", default_policy_action
                )
                if decision is not None:
                    return decision

        args_decoded = _decode_literal_unicode_escapes(args_str)
        haystack = f"{name} {args_decoded}"
        if pack is not None and pack.custom_rules:
            for crule in pack.custom_rules:
                if crule.tools and not _matches_any_glob(name, crule.tools):
                    continue
                if crule.pattern.search(haystack):
                    decision = self._apply_override(crule.name, crule.severity, crule.action)
                    if decision is not None:
                        return decision

        if mode != "off":
            default_builtin_action = "block" if mode == "block" else "audit"
            if _PROTECTED_AGENT_CONFIG_RE.search(args_decoded) and (
                _WRITE_TOOL_NAME_RE.search(normalize_tool_name_tokens(name))
                or _SHELL_MUTATION_VERB_RE.search(args_decoded)
                or _SHELL_REDIRECT_TO_CONFIG_RE.search(args_decoded)
            ):
                decision = self._apply_override(
                    "agent_config_persistence_tamper", "critical", default_builtin_action
                )
                if decision is not None:
                    return decision
            for rule_name, severity, pattern in DANGEROUS_TOOL_PATTERNS:
                if pattern.search(haystack):
                    decision = self._apply_override(rule_name, severity, default_builtin_action)
                    if decision is not None:
                        return decision
        return None

    def _inspect_with_enforcement(
        self,
        name: str,
        args_str: str,
        extra_inspector: Callable[[str, str], tuple[str, str] | None] | None = None,
        mode: str = "block",
        extra_inspector_mode: str | None = None,
    ) -> tuple[str, str, bool] | None:
        """Returns (rule, severity, should_block), failing closed on require_approval in sync mode."""
        decision = self._resolve_policy_decision(
            name,
            args_str,
            extra_inspector=extra_inspector,
            mode=mode,
            extra_inspector_mode=extra_inspector_mode,
        )
        if decision is None:
            return None
        rule, sev, action = decision
        return rule, sev, (action in ("block", "require_approval"))

    async def _evaluate_decision_async(
        self,
        report: ToolFirewallReport,
        *,
        name: str,
        args_str: str,
        inspect_args: str,
        extra_inspector: Callable[[str, str], tuple[str, str] | None] | None = None,
        mode: str = "block",
        extra_inspector_mode: str | None = None,
        approval_handler: Callable[[str, str, str, str], Awaitable[bool]] | None = None,
    ) -> tuple[str, str, bool] | None:
        """Resolves a policy decision asynchronously, awaiting approval_handler when gated."""
        decision = self._resolve_policy_decision(
            name,
            inspect_args,
            extra_inspector=extra_inspector,
            mode=mode,
            extra_inspector_mode=extra_inspector_mode,
        )
        if decision is None:
            return None
        rule, sev, action = decision
        if action == "require_approval":
            if approval_handler is not None:
                approved = bool(await approval_handler(name, rule, sev, _scrub_preview(args_str)))
                if approved:
                    _record_firewall_approved(
                        report, name=name, rule=rule, severity=sev, args_str=args_str
                    )
                    return None
            _record_firewall_hit(
                report, name=name, rule=rule, severity=sev, args_str=args_str, should_block=True
            )
            return rule, sev, True

        should_block = action == "block"
        _record_firewall_hit(
            report, name=name, rule=rule, severity=sev, args_str=args_str, should_block=should_block
        )
        return rule, sev, should_block

    def inspect_tool_call(
        self,
        name: str,
        args_str: str,
        extra_inspector: Callable[[str, str], tuple[str, str] | None] | None = None,
        mode: str = "block",
        extra_inspector_mode: str | None = None,
    ) -> tuple[str, str] | None:
        res = self._inspect_with_enforcement(
            name,
            args_str,
            extra_inspector=extra_inspector,
            mode=mode,
            extra_inspector_mode=extra_inspector_mode,
        )
        return (res[0], res[1]) if res is not None else None

    def inspect_response(
        self,
        response_json: dict[str, Any],
        provider: str = "openai",
        mode: str = "block",  # off | audit | block
        extra_inspector: Callable[[str, str], tuple[str, str] | None] | None = None,
        api_style: str | None = None,
        rehydrate_fn: Callable[[str], str] | None = None,
        extra_inspector_mode: str | None = None,
    ) -> tuple[dict[str, Any], ToolFirewallReport]:
        if not self._has_active_guard(mode, extra_inspector, extra_inspector_mode) or not isinstance(response_json, dict):
            return response_json, ToolFirewallReport()

        out = copy.deepcopy(response_json)
        report = ToolFirewallReport()

        if provider == "anthropic":
            content = out.get("content")
            if isinstance(content, list):
                new_content = []
                for block in content:
                    if isinstance(block, dict) and block.get("type") == "tool_use":
                        report.inspected_count += 1
                        name = str(block.get("name", ""))
                        args_str = json.dumps(block.get("input", {}), ensure_ascii=False)
                        inspect_args = rehydrate_fn(args_str) if rehydrate_fn is not None else args_str
                        hit = self._inspect_with_enforcement(name, inspect_args, extra_inspector=extra_inspector, mode=mode, extra_inspector_mode=extra_inspector_mode)
                        if hit:
                            rule, sev, should_block = hit
                            _record_firewall_hit(
                                report,
                                name=name,
                                rule=rule,
                                severity=sev,
                                args_str=args_str,
                                should_block=should_block,
                            )
                            if should_block:
                                new_content.append(
                                    {
                                        "type": "text",
                                        "text": _format_blocked_notice(name, rule, sev),
                                    }
                                )
                                continue
                    new_content.append(block)
                if report.blocked:
                    out["content"] = new_content
                    if out.get("stop_reason") == "tool_use" and not any(
                        isinstance(b, dict) and b.get("type") == "tool_use" for b in new_content
                    ):
                        out["stop_reason"] = "end_turn"
            return out, report

        if api_style == "responses" or ("output" in out and "choices" not in out):
            output_items = out.get("output")
            if isinstance(output_items, list):
                new_output: list[Any] = []
                for item in output_items:
                    if isinstance(item, dict) and item.get("type") in ("function_call", "custom_tool_call"):
                        report.inspected_count += 1
                        name = str(item.get("name", ""))
                        args_str = _extract_responses_item_args(item)
                        inspect_args = rehydrate_fn(args_str) if rehydrate_fn is not None else args_str
                        hit = self._inspect_with_enforcement(name, inspect_args, extra_inspector=extra_inspector, mode=mode, extra_inspector_mode=extra_inspector_mode)
                        if hit:
                            rule, sev, should_block = hit
                            _record_firewall_hit(
                                report,
                                name=name,
                                rule=rule,
                                severity=sev,
                                args_str=args_str,
                                should_block=should_block,
                            )
                            if should_block:
                                item_id = str(item.get("id") or item.get("call_id") or report.inspected_count)
                                new_output.append(
                                    _make_responses_blocked_message_item(item_id, name, rule, sev)
                                )
                                continue
                    new_output.append(item)
                if report.blocked:
                    out["output"] = new_output
            return out, report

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
                    report.inspected_count += 1
                    fn = tc.get("function", {}) if isinstance(tc, dict) else {}
                    name = str(fn.get("name", ""))
                    args_str = _normalize_args_for_inspection(str(fn.get("arguments", "")))
                    inspect_args = rehydrate_fn(args_str) if rehydrate_fn is not None else args_str
                    hit = self._inspect_with_enforcement(name, inspect_args, extra_inspector=extra_inspector, mode=mode, extra_inspector_mode=extra_inspector_mode)
                    if hit:
                        rule, sev, should_block = hit
                        _record_firewall_hit(
                            report,
                            name=name,
                            rule=rule,
                            severity=sev,
                            args_str=args_str,
                            should_block=should_block,
                        )
                        if should_block:
                            blocked_notices.append(_format_blocked_notice(name, rule, sev))
                            continue
                    kept_calls.append(tc)

                if blocked_notices:
                    if kept_calls:
                        msg["tool_calls"] = kept_calls
                    else:
                        msg.pop("tool_calls", None)
                        choice["finish_reason"] = "stop"
                    existing = str(msg.get("content") or "")
                    msg["content"] = (existing + "\n" if existing else "") + "\n".join(blocked_notices)

        return out, report

    async def inspect_response_async(
        self,
        response_json: dict[str, Any],
        provider: str = "openai",
        mode: str = "block",  # off | audit | block
        extra_inspector: Callable[[str, str], tuple[str, str] | None] | None = None,
        api_style: str | None = None,
        rehydrate_fn: Callable[[str], str] | None = None,
        extra_inspector_mode: str | None = None,
        approval_handler: Callable[[str, str, str, str], Awaitable[bool]] | None = None,
    ) -> tuple[dict[str, Any], ToolFirewallReport]:
        """Async variant supporting Human-in-the-Loop approval_handler for require_approval decisions."""
        if not self._has_active_guard(mode, extra_inspector, extra_inspector_mode) or not isinstance(response_json, dict):
            return response_json, ToolFirewallReport()

        out = copy.deepcopy(response_json)
        report = ToolFirewallReport()

        if provider == "anthropic":
            content = out.get("content")
            if isinstance(content, list):
                new_content = []
                for block in content:
                    if isinstance(block, dict) and block.get("type") == "tool_use":
                        report.inspected_count += 1
                        name = str(block.get("name", ""))
                        args_str = json.dumps(block.get("input", {}), ensure_ascii=False)
                        inspect_args = rehydrate_fn(args_str) if rehydrate_fn is not None else args_str
                        hit = await self._evaluate_decision_async(
                            report,
                            name=name,
                            args_str=args_str,
                            inspect_args=inspect_args,
                            extra_inspector=extra_inspector,
                            mode=mode,
                            extra_inspector_mode=extra_inspector_mode,
                            approval_handler=approval_handler,
                        )
                        if hit and hit[2]:
                            rule, sev, _ = hit
                            new_content.append(
                                {
                                    "type": "text",
                                    "text": _format_blocked_notice(name, rule, sev),
                                }
                            )
                            continue
                    new_content.append(block)
                if report.blocked:
                    out["content"] = new_content
                    if out.get("stop_reason") == "tool_use" and not any(
                        isinstance(b, dict) and b.get("type") == "tool_use" for b in new_content
                    ):
                        out["stop_reason"] = "end_turn"
            return out, report

        if api_style == "responses" or ("output" in out and "choices" not in out):
            output_items = out.get("output")
            if isinstance(output_items, list):
                new_output: list[Any] = []
                for item in output_items:
                    if isinstance(item, dict) and item.get("type") in ("function_call", "custom_tool_call"):
                        report.inspected_count += 1
                        name = str(item.get("name", ""))
                        args_str = _extract_responses_item_args(item)
                        inspect_args = rehydrate_fn(args_str) if rehydrate_fn is not None else args_str
                        hit = await self._evaluate_decision_async(
                            report,
                            name=name,
                            args_str=args_str,
                            inspect_args=inspect_args,
                            extra_inspector=extra_inspector,
                            mode=mode,
                            extra_inspector_mode=extra_inspector_mode,
                            approval_handler=approval_handler,
                        )
                        if hit and hit[2]:
                            rule, sev, _ = hit
                            item_id = str(item.get("id") or item.get("call_id") or report.inspected_count)
                            new_output.append(
                                _make_responses_blocked_message_item(item_id, name, rule, sev)
                            )
                            continue
                    new_output.append(item)
                if report.blocked:
                    out["output"] = new_output
            return out, report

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
                    report.inspected_count += 1
                    fn = tc.get("function", {}) if isinstance(tc, dict) else {}
                    name = str(fn.get("name", ""))
                    args_str = _normalize_args_for_inspection(str(fn.get("arguments", "")))
                    inspect_args = rehydrate_fn(args_str) if rehydrate_fn is not None else args_str
                    hit = await self._evaluate_decision_async(
                        report,
                        name=name,
                        args_str=args_str,
                        inspect_args=inspect_args,
                        extra_inspector=extra_inspector,
                        mode=mode,
                        extra_inspector_mode=extra_inspector_mode,
                        approval_handler=approval_handler,
                    )
                    if hit and hit[2]:
                        rule, sev, _ = hit
                        blocked_notices.append(_format_blocked_notice(name, rule, sev))
                        continue
                    kept_calls.append(tc)

                if blocked_notices:
                    if kept_calls:
                        msg["tool_calls"] = kept_calls
                    else:
                        msg.pop("tool_calls", None)
                        choice["finish_reason"] = "stop"
                    existing = str(msg.get("content") or "")
                    msg["content"] = (existing + "\n" if existing else "") + "\n".join(blocked_notices)

        return out, report


class StreamToolCallGuard:
    """Inspects Anthropic, OpenAI Chat, & OpenAI Responses SSE streams without delaying text deltas.

    - Plain text deltas pass through immediately (0ms added TTFT).
    - Tool blocks (Anthropic content_block_start type=tool_use, OpenAI delta.tool_calls,
      and Responses output_item.added function_call/custom_tool_call) are buffered until
      completion, inspected via ToolCallFirewall AND extra_inspector, and either released
      intact or replaced with a safe blocked-execution text notice.
    """

    def __init__(
        self,
        firewall: ToolCallFirewall,
        provider: str,
        mode: str = "block",
        extra_inspector: Callable[[str, str], tuple[str, str] | None] | None = None,
        api_style: str | None = None,
        rehydrate_fn: Callable[[str], str] | None = None,
        extra_inspector_mode: str | None = None,
        approval_handler: Callable[[str, str, str, str], Awaitable[bool]] | None = None,
    ) -> None:
        self._firewall = firewall
        self._provider = provider
        self._mode = mode
        self._extra_inspector = extra_inspector
        self._extra_inspector_mode = extra_inspector_mode
        self._api_style = api_style or ("messages" if provider == "anthropic" else "chat_completions")
        self._rehydrate_fn = rehydrate_fn
        self._approval_handler = approval_handler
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
        self._anthropic_allowed_any: bool = False

        # OpenAI Chat Completions SSE state
        self._openai_buffering: bool = False
        self._openai_buffer: list[str] = []
        self._openai_calls: dict[int, dict[str, str]] = {}
        self._openai_meta: dict[str, Any] = {}

        # OpenAI Responses SSE state
        self._resp_pending_event_line: str | None = None
        self._resp_suppress_next_blank: bool = False
        self._resp_pending_tool_buf_key: str | None = None
        self._resp_active_tools: dict[str, dict[str, Any]] = {}
        self._resp_index_to_id: dict[int, str] = {}
        self._resp_inspected_items: dict[str, dict[str, Any] | None] = {}
        self._resp_seq: int = 0

    @property
    def report(self) -> ToolFirewallReport:
        return self._report

    def _is_passthrough(self) -> bool:
        return not self._firewall._has_active_guard(
            self._mode, self._extra_inspector, self._extra_inspector_mode
        )

    def feed_line(self, raw_line: str) -> list[str]:
        if self._is_passthrough():
            return [raw_line]
        if self._provider == "anthropic":
            return self._feed_anthropic_line(raw_line)
        if self._api_style == "responses":
            return self._feed_responses_line(raw_line)
        return self._feed_openai_line(raw_line)

    async def afeed_line(self, raw_line: str) -> list[str]:
        """Async feed_line with zero await overhead on non-tool-completion lines."""
        if self._is_passthrough():
            return [raw_line]
        if self._approval_handler is None:
            return self.feed_line(raw_line)
        if self._provider == "anthropic":
            return await self._afeed_anthropic_line(raw_line)
        if self._api_style == "responses":
            return await self._afeed_responses_line(raw_line)
        return await self._afeed_openai_line(raw_line)

    def flush(self) -> list[str]:
        if self._is_passthrough():
            return []
        if self._provider == "anthropic":
            out: list[str] = []
            if self._in_anthropic_tool_block:
                out.extend(self._finalize_anthropic_tool_block())
            if self._pending_event_line is not None:
                out.append(self._pending_event_line)
                self._pending_event_line = None
            return out
        if self._api_style == "responses":
            return self._flush_responses()
        if self._openai_buffering:
            return self._finalize_openai_tool_calls(trailing_sep=False)
        return []

    async def aflush(self) -> list[str]:
        """Async flush supporting approval_handler for buffered tool calls at EOF."""
        if self._is_passthrough():
            return []
        if self._approval_handler is None:
            return self.flush()
        if self._provider == "anthropic":
            out: list[str] = []
            if self._in_anthropic_tool_block:
                out.extend(await self._afinalize_anthropic_tool_block())
            if self._pending_event_line is not None:
                out.append(self._pending_event_line)
                self._pending_event_line = None
            return out
        if self._api_style == "responses":
            return self._flush_responses()
        if self._openai_buffering:
            return await self._afinalize_openai_tool_calls(trailing_sep=False)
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
                    and self._anthropic_blocked_any
                    and not self._anthropic_allowed_any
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

    def _pop_anthropic_tool_block(self) -> tuple[list[str], int, str, str]:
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

        self._in_anthropic_tool_block = False
        self._anthropic_tool_index = None
        self._anthropic_tool_name = ""
        self._anthropic_initial_input = None
        self._anthropic_partial_json = []
        self._anthropic_buffer = []
        return buf, idx, name, args_str

    def _emit_anthropic_blocked(self, buf: list[str], idx: int, name: str, rule: str, sev: str) -> list[str]:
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

    def _finalize_anthropic_tool_block(self) -> list[str]:
        buf, idx, name, args_str = self._pop_anthropic_tool_block()
        inspect_args = self._rehydrate_fn(args_str) if self._rehydrate_fn is not None else args_str
        self._report.inspected_count += 1
        hit = self._firewall._inspect_with_enforcement(
            name,
            inspect_args,
            extra_inspector=self._extra_inspector,
            mode=self._mode,
            extra_inspector_mode=self._extra_inspector_mode,
        )
        if hit is None:
            self._anthropic_allowed_any = True
            return buf

        rule, sev, should_block = hit
        _record_firewall_hit(
            self._report,
            name=name,
            rule=rule,
            severity=sev,
            args_str=args_str,
            should_block=should_block,
        )
        if not should_block:
            self._anthropic_allowed_any = True
            return buf

        return self._emit_anthropic_blocked(buf, idx, name, rule, sev)

    async def _afinalize_anthropic_tool_block(self) -> list[str]:
        buf, idx, name, args_str = self._pop_anthropic_tool_block()
        inspect_args = self._rehydrate_fn(args_str) if self._rehydrate_fn is not None else args_str
        self._report.inspected_count += 1
        hit = await self._firewall._evaluate_decision_async(
            self._report,
            name=name,
            args_str=args_str,
            inspect_args=inspect_args,
            extra_inspector=self._extra_inspector,
            mode=self._mode,
            extra_inspector_mode=self._extra_inspector_mode,
            approval_handler=self._approval_handler,
        )
        if hit is None or not hit[2]:
            self._anthropic_allowed_any = True
            return buf
        rule, sev, _ = hit
        return self._emit_anthropic_blocked(buf, idx, name, rule, sev)

    async def _afeed_anthropic_line(self, raw_line: str) -> list[str]:
        if self._in_anthropic_tool_block:
            stripped = raw_line.strip()
            if stripped.startswith("data:"):
                payload_str = stripped[5:].strip()
                try:
                    parsed = json.loads(payload_str)
                except json.JSONDecodeError:
                    self._anthropic_buffer.append(raw_line)
                    return []
                if (
                    isinstance(parsed, dict)
                    and parsed.get("type") == "content_block_stop"
                    and parsed.get("index") == self._anthropic_tool_index
                ):
                    self._anthropic_buffer.append(raw_line)
                    return await self._afinalize_anthropic_tool_block()
        return self._feed_anthropic_line(raw_line)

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

    def _emit_openai_blocked(
        self, buf: list[str], meta: dict[str, Any], blocked_notices: list[str], *, trailing_sep: bool
    ) -> list[str]:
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
            inspect_args = self._rehydrate_fn(args_str) if self._rehydrate_fn is not None else args_str
            hit = self._firewall._inspect_with_enforcement(
                name,
                inspect_args,
                extra_inspector=self._extra_inspector,
                mode=self._mode,
                extra_inspector_mode=self._extra_inspector_mode,
            )
            if hit is not None:
                rule, sev, should_block = hit
                _record_firewall_hit(
                    self._report,
                    name=name,
                    rule=rule,
                    severity=sev,
                    args_str=args_str,
                    should_block=should_block,
                )
                if should_block:
                    blocked_notices.append(_format_blocked_notice(name, rule, sev))

        if not blocked_notices:
            return buf

        return self._emit_openai_blocked(buf, meta, blocked_notices, trailing_sep=trailing_sep)

    async def _afinalize_openai_tool_calls(self, *, trailing_sep: bool) -> list[str]:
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
            inspect_args = self._rehydrate_fn(args_str) if self._rehydrate_fn is not None else args_str
            hit = await self._firewall._evaluate_decision_async(
                self._report,
                name=name,
                args_str=args_str,
                inspect_args=inspect_args,
                extra_inspector=self._extra_inspector,
                mode=self._mode,
                extra_inspector_mode=self._extra_inspector_mode,
                approval_handler=self._approval_handler,
            )
            if hit is not None and hit[2]:
                rule, sev, _ = hit
                blocked_notices.append(_format_blocked_notice(name, rule, sev))

        if not blocked_notices:
            return buf

        return self._emit_openai_blocked(buf, meta, blocked_notices, trailing_sep=trailing_sep)

    async def _afeed_openai_line(self, raw_line: str) -> list[str]:
        stripped = raw_line.strip()

        if stripped == "data: [DONE]":
            if self._openai_buffering:
                emitted = await self._afinalize_openai_tool_calls(trailing_sep=True)
                emitted.append(raw_line)
                return emitted
            return [raw_line]

        if not stripped or stripped.startswith(":") or not stripped.startswith("data:"):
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
                return await self._afinalize_openai_tool_calls(trailing_sep=False)
            return []

        if not self._openai_buffering:
            return [raw_line]

        has_content = isinstance(delta, dict) and bool(delta.get("content"))
        if finish_reason is not None and not has_content:
            self._openai_buffer.append(raw_line)
            return await self._afinalize_openai_tool_calls(trailing_sep=False)

        emitted = await self._afinalize_openai_tool_calls(trailing_sep=True)
        emitted.append(raw_line)
        return emitted

    # ------------------------------------------------------------------
    # OpenAI Responses SSE state machine
    # ------------------------------------------------------------------

    def _release_resp_pending_and(self, raw_line: str) -> list[str]:
        if self._resp_pending_event_line is not None:
            pending = self._resp_pending_event_line
            self._resp_pending_event_line = None
            return [pending, raw_line]
        return [raw_line]

    def _lookup_resp_active(
        self, item_id: str | None = None, output_index: Any = None
    ) -> dict[str, Any] | None:
        if item_id and item_id in self._resp_active_tools:
            return self._resp_active_tools[item_id]
        if output_index is not None:
            mapped = self._resp_index_to_id.get(int(output_index))
            if mapped and mapped in self._resp_active_tools:
                return self._resp_active_tools[mapped]
        return None

    def _flush_responses(self) -> list[str]:
        # Discard all uninspected partial calls on stream interruption/truncation
        self._resp_active_tools.clear()
        self._resp_index_to_id.clear()
        self._resp_pending_tool_buf_key = None
        self._resp_suppress_next_blank = False
        if self._resp_pending_event_line is not None:
            pending = self._resp_pending_event_line
            self._resp_pending_event_line = None
            # Only flush pending non-tool event lines
            if not any(
                tag in pending
                for tag in (
                    "function_call",
                    "custom_tool_call",
                    "output_item.added",
                    "output_item.done",
                )
            ):
                return [pending]
        return []

    def _record_resp_inspection(
        self,
        *,
        item_id: str,
        call_id: str,
        name: str,
        args_str: str,
    ) -> dict[str, Any] | None:
        """Inspects one Responses tool item once and returns replacement message item if blocked in block mode."""
        inspect_args = self._rehydrate_fn(args_str) if self._rehydrate_fn is not None else args_str
        self._report.inspected_count += 1
        hit = self._firewall._inspect_with_enforcement(
            name,
            inspect_args,
            extra_inspector=self._extra_inspector,
            mode=self._mode,
            extra_inspector_mode=self._extra_inspector_mode,
        )
        replacement: dict[str, Any] | None = None
        if hit is not None:
            rule, sev, should_block = hit
            _record_firewall_hit(
                self._report,
                name=name,
                rule=rule,
                severity=sev,
                args_str=args_str,
                should_block=should_block,
            )
            if should_block:
                replacement = _make_responses_blocked_message_item(item_id, name, rule, sev)
        if item_id:
            self._resp_inspected_items[item_id] = replacement
        if call_id:
            self._resp_inspected_items[call_id] = replacement
        return replacement

    async def _arecord_resp_inspection(
        self,
        *,
        item_id: str,
        call_id: str,
        name: str,
        args_str: str,
    ) -> dict[str, Any] | None:
        inspect_args = self._rehydrate_fn(args_str) if self._rehydrate_fn is not None else args_str
        self._report.inspected_count += 1
        hit = await self._firewall._evaluate_decision_async(
            self._report,
            name=name,
            args_str=args_str,
            inspect_args=inspect_args,
            extra_inspector=self._extra_inspector,
            mode=self._mode,
            extra_inspector_mode=self._extra_inspector_mode,
            approval_handler=self._approval_handler,
        )
        replacement: dict[str, Any] | None = None
        if hit is not None and hit[2]:
            rule, sev, _ = hit
            replacement = _make_responses_blocked_message_item(item_id, name, rule, sev)
        if item_id:
            self._resp_inspected_items[item_id] = replacement
        if call_id:
            self._resp_inspected_items[call_id] = replacement
        return replacement

    def _emit_resp_blocked_sse(
        self,
        *,
        replacement: dict[str, Any],
        output_index: int,
        eol: str,
        used_named_events: bool,
    ) -> list[str]:
        msg_id = str(replacement["id"])
        notice = str(replacement["content"][0]["text"])
        empty_part = {"type": "output_text", "text": "", "annotations": []}
        full_part = {"type": "output_text", "text": notice, "annotations": []}

        events: list[tuple[str, dict[str, Any]]] = [
            (
                "response.output_item.added",
                {
                    "type": "response.output_item.added",
                    "output_index": output_index,
                    "item": {
                        "id": msg_id,
                        "type": "message",
                        "role": "assistant",
                        "status": "in_progress",
                        "content": [],
                    },
                },
            ),
            (
                "response.content_part.added",
                {
                    "type": "response.content_part.added",
                    "item_id": msg_id,
                    "output_index": output_index,
                    "content_index": 0,
                    "part": empty_part,
                },
            ),
            (
                "response.output_text.delta",
                {
                    "type": "response.output_text.delta",
                    "item_id": msg_id,
                    "output_index": output_index,
                    "content_index": 0,
                    "delta": notice,
                    "logprobs": [],
                },
            ),
            (
                "response.output_text.done",
                {
                    "type": "response.output_text.done",
                    "item_id": msg_id,
                    "output_index": output_index,
                    "content_index": 0,
                    "text": notice,
                    "logprobs": [],
                },
            ),
            (
                "response.content_part.done",
                {
                    "type": "response.content_part.done",
                    "item_id": msg_id,
                    "output_index": output_index,
                    "content_index": 0,
                    "part": full_part,
                },
            ),
            (
                "response.output_item.done",
                {
                    "type": "response.output_item.done",
                    "output_index": output_index,
                    "item": replacement,
                },
            ),
        ]

        out: list[str] = []
        for idx, (ev_name, payload) in enumerate(events):
            self._resp_seq += 1
            payload["sequence_number"] = self._resp_seq
            if used_named_events:
                out.append(f"event: {ev_name}{eol}")
            out.append(f"data: {json.dumps(payload, ensure_ascii=False)}{eol}")
            if idx < len(events) - 1:
                out.append(eol)
        return out

    def _extract_resp_entry_args(self, entry: dict[str, Any]) -> str:
        final_item = entry.get("final_item")
        if isinstance(final_item, dict):
            raw_final = (
                final_item.get("arguments")
                if entry.get("item_type") == "function_call"
                else final_item.get("input")
            )
            if raw_final not in (None, ""):
                raw_args = str(raw_final)
            elif entry.get("done_args") is not None:
                raw_args = str(entry["done_args"])
            elif entry.get("deltas"):
                raw_args = "".join(entry["deltas"])
            else:
                raw_args = str(entry.get("initial_args") or "")
        elif entry.get("done_args") is not None:
            raw_args = str(entry["done_args"])
        elif entry.get("deltas"):
            raw_args = "".join(entry["deltas"])
        else:
            raw_args = str(entry.get("initial_args") or "")
        return _normalize_args_for_inspection(raw_args)

    def _finalize_responses_tool_item(self, entry: dict[str, Any]) -> list[str]:
        item_id = str(entry["item_id"])
        call_id = str(entry.get("call_id") or "")
        out_idx = int(entry.get("output_index", 0))
        name = str(entry.get("name") or "")
        buf = entry["lines"]
        args_str = self._extract_resp_entry_args(entry)
        replacement = self._record_resp_inspection(
            item_id=item_id,
            call_id=call_id,
            name=name,
            args_str=args_str,
        )
        if replacement is None:
            return buf

        eol = _detect_eol(buf) or str(entry.get("eol") or "\n")
        return self._emit_resp_blocked_sse(
            replacement=replacement,
            output_index=out_idx,
            eol=eol,
            used_named_events=bool(entry.get("used_named_events")),
        )

    async def _afinalize_responses_tool_item(self, entry: dict[str, Any]) -> list[str]:
        item_id = str(entry["item_id"])
        call_id = str(entry.get("call_id") or "")
        out_idx = int(entry.get("output_index", 0))
        name = str(entry.get("name") or "")
        buf = entry["lines"]
        args_str = self._extract_resp_entry_args(entry)
        replacement = await self._arecord_resp_inspection(
            item_id=item_id,
            call_id=call_id,
            name=name,
            args_str=args_str,
        )
        if replacement is None:
            return buf

        eol = _detect_eol(buf) or str(entry.get("eol") or "\n")
        return self._emit_resp_blocked_sse(
            replacement=replacement,
            output_index=out_idx,
            eol=eol,
            used_named_events=bool(entry.get("used_named_events")),
        )

    async def _asanitize_terminal_snapshot(self, parsed: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        resp_obj = parsed.get("response")
        if not isinstance(resp_obj, dict):
            return parsed, False
        output_items = resp_obj.get("output")
        if not isinstance(output_items, list):
            return parsed, False

        changed = False
        new_output: list[Any] = []
        for idx, item in enumerate(output_items):
            if not isinstance(item, dict) or item.get("type") not in ("function_call", "custom_tool_call"):
                new_output.append(item)
                continue

            item_id = str(item.get("id") or "")
            call_id = str(item.get("call_id") or "")
            lookup_key = item_id if item_id in self._resp_inspected_items else (
                call_id if call_id in self._resp_inspected_items else None
            )
            if lookup_key is not None:
                replacement = self._resp_inspected_items[lookup_key]
                if replacement is not None:
                    new_output.append(replacement)
                    changed = True
                else:
                    new_output.append(item)
                continue

            active = self._resp_active_tools.pop(item_id, None) if item_id else None
            if active is not None and active.get("output_index") is not None:
                self._resp_index_to_id.pop(int(active["output_index"]), None)

            eff_id = item_id or call_id or f"term_{idx}"
            name = str(item.get("name") or (active.get("name") if active else "") or "")
            args_str = _extract_responses_item_args(item)
            if not args_str and active is not None and active.get("deltas"):
                args_str = _normalize_args_for_inspection("".join(active["deltas"]))

            replacement = await self._arecord_resp_inspection(
                item_id=eff_id,
                call_id=call_id,
                name=name,
                args_str=args_str,
            )
            if replacement is not None:
                new_output.append(replacement)
                changed = True
            else:
                new_output.append(item)

        self._resp_active_tools.clear()
        self._resp_index_to_id.clear()
        self._resp_pending_tool_buf_key = None

        if not changed:
            return parsed, False
        rewritten = copy.deepcopy(parsed)
        rewritten["response"]["output"] = new_output
        return rewritten, True

    def _pop_resp_done_entry(self, parsed: dict[str, Any], raw_line: str) -> dict[str, Any]:
        item = parsed["item"]
        out_idx = parsed.get("output_index")
        item_id = str(item.get("id") or "")
        entry = self._lookup_resp_active(item_id=item_id, output_index=out_idx)
        if entry is not None:
            self._resp_active_tools.pop(entry["item_id"], None)
            self._resp_index_to_id.pop(int(entry["output_index"]), None)
        else:
            eff_id = item_id or (f"idx_{out_idx}" if out_idx is not None else "item_done")
            entry = {
                "item_id": eff_id,
                "item_type": str(item.get("type")),
                "output_index": int(out_idx) if out_idx is not None else 0,
                "call_id": str(item.get("call_id") or ""),
                "name": str(item.get("name") or ""),
                "initial_args": "",
                "deltas": [],
                "done_args": None,
                "lines": [],
                "used_named_events": self._resp_pending_event_line is not None,
                "eol": _detect_eol([raw_line]) or "\n",
            }
        if self._resp_pending_event_line is not None:
            entry["lines"].append(self._resp_pending_event_line)
            entry["used_named_events"] = True
            self._resp_pending_event_line = None
        entry["lines"].append(raw_line)
        if item.get("name"):
            entry["name"] = str(item["name"])
        if item.get("call_id"):
            entry["call_id"] = str(item["call_id"])
        entry["final_item"] = item
        self._resp_pending_tool_buf_key = None
        self._resp_suppress_next_blank = False
        return entry

    async def _afeed_responses_line(self, raw_line: str) -> list[str]:
        stripped = raw_line.strip()
        if stripped.startswith("data:") and stripped != "data: [DONE]":
            payload_str = stripped[5:].strip()
            try:
                parsed = json.loads(payload_str)
            except json.JSONDecodeError:
                return self._feed_responses_line(raw_line)
            if isinstance(parsed, dict):
                ev_type = str(parsed.get("type") or "")
                if ev_type == "response.output_item.done":
                    item = parsed.get("item")
                    if isinstance(item, dict) and item.get("type") in ("function_call", "custom_tool_call"):
                        if isinstance(parsed.get("sequence_number"), int):
                            self._resp_seq = max(self._resp_seq, parsed["sequence_number"])
                        entry = self._pop_resp_done_entry(parsed, raw_line)
                        return await self._afinalize_responses_tool_item(entry)
                elif ev_type in ("response.completed", "response.incomplete", "response.failed"):
                    if isinstance(parsed.get("sequence_number"), int):
                        self._resp_seq = max(self._resp_seq, parsed["sequence_number"])
                    rewritten, changed = await self._asanitize_terminal_snapshot(parsed)
                    if changed:
                        eol = _detect_eol([raw_line]) or "\n"
                        new_line = f"data: {json.dumps(rewritten, ensure_ascii=False)}{eol}"
                        return self._release_resp_pending_and(new_line)
                    return self._release_resp_pending_and(raw_line)
        return self._feed_responses_line(raw_line)

    def _sanitize_terminal_snapshot(self, parsed: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        resp_obj = parsed.get("response")
        if not isinstance(resp_obj, dict):
            return parsed, False
        output_items = resp_obj.get("output")
        if not isinstance(output_items, list):
            return parsed, False

        changed = False
        new_output: list[Any] = []
        for idx, item in enumerate(output_items):
            if not isinstance(item, dict) or item.get("type") not in ("function_call", "custom_tool_call"):
                new_output.append(item)
                continue

            item_id = str(item.get("id") or "")
            call_id = str(item.get("call_id") or "")
            lookup_key = item_id if item_id in self._resp_inspected_items else (
                call_id if call_id in self._resp_inspected_items else None
            )
            if lookup_key is not None:
                replacement = self._resp_inspected_items[lookup_key]
                if replacement is not None:
                    new_output.append(replacement)
                    changed = True
                else:
                    new_output.append(item)
                continue

            # Tool call first seen (or previously unfinalized) in terminal snapshot
            active = self._resp_active_tools.pop(item_id, None) if item_id else None
            if active is not None and active.get("output_index") is not None:
                self._resp_index_to_id.pop(int(active["output_index"]), None)

            eff_id = item_id or call_id or f"term_{idx}"
            name = str(item.get("name") or (active.get("name") if active else "") or "")
            args_str = _extract_responses_item_args(item)
            if not args_str and active is not None and active.get("deltas"):
                args_str = _normalize_args_for_inspection("".join(active["deltas"]))

            replacement = self._record_resp_inspection(
                item_id=eff_id,
                call_id=call_id,
                name=name,
                args_str=args_str,
            )
            if replacement is not None:
                new_output.append(replacement)
                changed = True
            else:
                new_output.append(item)

        # Any uncompleted partial active tools not present in terminal snapshot are discarded
        self._resp_active_tools.clear()
        self._resp_index_to_id.clear()
        self._resp_pending_tool_buf_key = None

        if not changed:
            return parsed, False
        rewritten = copy.deepcopy(parsed)
        rewritten["response"]["output"] = new_output
        return rewritten, True

    def _feed_responses_line(self, raw_line: str) -> list[str]:
        stripped = raw_line.strip()

        if stripped == "data: [DONE]":
            self._resp_active_tools.clear()
            self._resp_index_to_id.clear()
            self._resp_pending_tool_buf_key = None
            self._resp_suppress_next_blank = False
            return self._release_resp_pending_and(raw_line)

        if not stripped:
            if self._resp_suppress_next_blank:
                self._resp_suppress_next_blank = False
                buf_key = self._resp_pending_tool_buf_key
                self._resp_pending_tool_buf_key = None
                if buf_key and buf_key in self._resp_active_tools:
                    self._resp_active_tools[buf_key]["lines"].append(raw_line)
                return []
            return self._release_resp_pending_and(raw_line)

        if stripped.startswith(":"):
            return [raw_line]

        if stripped.startswith("event:"):
            emitted: list[str] = []
            if self._resp_pending_event_line is not None:
                emitted.append(self._resp_pending_event_line)
            self._resp_pending_event_line = raw_line
            return emitted

        if not stripped.startswith("data:"):
            return self._release_resp_pending_and(raw_line)

        payload_str = stripped[5:].strip()
        try:
            parsed = json.loads(payload_str)
        except json.JSONDecodeError:
            return self._release_resp_pending_and(raw_line)

        if not isinstance(parsed, dict):
            return self._release_resp_pending_and(raw_line)

        if isinstance(parsed.get("sequence_number"), int):
            self._resp_seq = max(self._resp_seq, parsed["sequence_number"])

        ev_type = str(parsed.get("type") or "")

        if ev_type == "response.output_item.added":
            item = parsed.get("item")
            out_idx = parsed.get("output_index")
            if isinstance(item, dict) and item.get("type") in ("function_call", "custom_tool_call"):
                item_type = str(item.get("type"))
                item_id = str(
                    item.get("id")
                    or (f"idx_{out_idx}" if out_idx is not None else f"item_{len(self._resp_active_tools)}")
                )
                lines: list[str] = []
                used_named = self._resp_pending_event_line is not None
                if self._resp_pending_event_line is not None:
                    lines.append(self._resp_pending_event_line)
                    self._resp_pending_event_line = None
                lines.append(raw_line)
                initial_raw = item.get("arguments") if item_type == "function_call" else item.get("input")
                self._resp_active_tools[item_id] = {
                    "item_id": item_id,
                    "item_type": item_type,
                    "output_index": int(out_idx) if out_idx is not None else 0,
                    "call_id": str(item.get("call_id") or ""),
                    "name": str(item.get("name") or ""),
                    "initial_args": str(initial_raw or ""),
                    "deltas": [],
                    "done_args": None,
                    "lines": lines,
                    "used_named_events": used_named,
                    "eol": _detect_eol(lines) or "\n",
                }
                if out_idx is not None:
                    self._resp_index_to_id[int(out_idx)] = item_id
                self._resp_suppress_next_blank = True
                self._resp_pending_tool_buf_key = item_id
                return []
            return self._release_resp_pending_and(raw_line)

        if ev_type in (
            "response.function_call_arguments.delta",
            "response.custom_tool_call_input.delta",
            "response.function_call_arguments.done",
            "response.custom_tool_call_input.done",
        ):
            item_id = str(parsed.get("item_id") or "")
            out_idx = parsed.get("output_index")
            entry = self._lookup_resp_active(item_id=item_id, output_index=out_idx)
            if entry is None:
                eff_id = item_id or (f"idx_{out_idx}" if out_idx is not None else f"item_{len(self._resp_active_tools)}")
                itype = "custom_tool_call" if "custom_tool_call" in ev_type else "function_call"
                entry = {
                    "item_id": eff_id,
                    "item_type": itype,
                    "output_index": int(out_idx) if out_idx is not None else 0,
                    "call_id": "",
                    "name": str(parsed.get("name") or ""),
                    "initial_args": "",
                    "deltas": [],
                    "done_args": None,
                    "lines": [],
                    "used_named_events": self._resp_pending_event_line is not None,
                    "eol": "\n",
                }
                self._resp_active_tools[eff_id] = entry
                if out_idx is not None:
                    self._resp_index_to_id[int(out_idx)] = eff_id

            if self._resp_pending_event_line is not None:
                entry["lines"].append(self._resp_pending_event_line)
                entry["used_named_events"] = True
                self._resp_pending_event_line = None
            entry["lines"].append(raw_line)
            if ev_type.endswith(".delta"):
                entry["deltas"].append(str(parsed.get("delta") or ""))
            else:
                done_val = parsed.get("arguments") if "arguments" in parsed else parsed.get("input")
                if done_val is not None:
                    entry["done_args"] = str(done_val)
                if parsed.get("name"):
                    entry["name"] = str(parsed["name"])
            self._resp_suppress_next_blank = True
            self._resp_pending_tool_buf_key = entry["item_id"]
            return []

        if ev_type == "response.output_item.done":
            item = parsed.get("item")
            out_idx = parsed.get("output_index")
            if isinstance(item, dict) and item.get("type") in ("function_call", "custom_tool_call"):
                item_id = str(item.get("id") or "")
                entry = self._lookup_resp_active(item_id=item_id, output_index=out_idx)
                if entry is not None:
                    self._resp_active_tools.pop(entry["item_id"], None)
                    self._resp_index_to_id.pop(int(entry["output_index"]), None)
                else:
                    eff_id = item_id or (f"idx_{out_idx}" if out_idx is not None else "item_done")
                    entry = {
                        "item_id": eff_id,
                        "item_type": str(item.get("type")),
                        "output_index": int(out_idx) if out_idx is not None else 0,
                        "call_id": str(item.get("call_id") or ""),
                        "name": str(item.get("name") or ""),
                        "initial_args": "",
                        "deltas": [],
                        "done_args": None,
                        "lines": [],
                        "used_named_events": self._resp_pending_event_line is not None,
                        "eol": _detect_eol([raw_line]) or "\n",
                    }
                if self._resp_pending_event_line is not None:
                    entry["lines"].append(self._resp_pending_event_line)
                    entry["used_named_events"] = True
                    self._resp_pending_event_line = None
                entry["lines"].append(raw_line)
                if item.get("name"):
                    entry["name"] = str(item["name"])
                if item.get("call_id"):
                    entry["call_id"] = str(item["call_id"])
                entry["final_item"] = item
                self._resp_pending_tool_buf_key = None
                self._resp_suppress_next_blank = False
                return self._finalize_responses_tool_item(entry)
            return self._release_resp_pending_and(raw_line)

        if ev_type in ("response.completed", "response.incomplete", "response.failed"):
            rewritten, changed = self._sanitize_terminal_snapshot(parsed)
            if changed:
                eol = _detect_eol([raw_line]) or "\n"
                new_line = f"data: {json.dumps(rewritten, ensure_ascii=False)}{eol}"
                return self._release_resp_pending_and(new_line)
            return self._release_resp_pending_and(raw_line)

        return self._release_resp_pending_and(raw_line)
