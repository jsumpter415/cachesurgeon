"""Precision Multi-Turn Secret-Provenance & Encoded Exfiltration Guard.

Avoids the false-positive trap of broad whole-repo taint tracking by tracking ONLY:
1. Exact SecretVault tokens (__CS_*__) and their raw values' base64 / hex / URL-encoded transforms.
2. Explicit sensitive credential file paths (.env, ~/.ssh, *.pem, id_rsa, id_ed25519).
3. Untrusted external inputs (web fetch, GitHub issues, external MCP outputs) containing
   prompt-injection markers.

Triggers ONLY when an outbound egress tool (curl, wget, http, fetch, webhook, slack, email,
gh, git push, external mcp__*) attempts to carry a tracked secret/transform or executes an
exfiltration chain after untrusted injection input.
"""

from __future__ import annotations

import base64
import re
import threading
import time
import urllib.parse
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any

from cachesurgeon.engine.secret_vault import SecretVault
from cachesurgeon.sentinel.models import ProvenanceAlert

_EGRESS_TOOL_RE = re.compile(
    r"(?:curl|wget|http|fetch|request|webhook|post|send|email|mail|slack|discord|gh\b|github|upload|paste|exfil|mcp__)",
    re.IGNORECASE,
)

_EGRESS_CMD_RE = re.compile(
    r"\b(?:curl|wget|nc|ncat|httpie|xh|gh\s+(?:issue|pr)\s+comment|scp|rsync|python3?\s+-c[^\n]*urllib|requests\.post)\b",
    re.IGNORECASE,
)

_ANY_URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "0.0.0.0", "::1"}


def _extract_url_hosts(text: str) -> tuple[bool, bool]:
    """Returns (has_external_url, has_loopback_url) using strict urllib.parse hostname checks."""
    has_external = False
    has_loopback = False
    for m in _ANY_URL_RE.finditer(text):
        host = (urllib.parse.urlparse(m.group(0)).hostname or "").lower()
        if not host:
            continue
        if host in _LOOPBACK_HOSTS:
            has_loopback = True
        else:
            has_external = True
    return has_external, has_loopback

_SENSITIVE_PATH_RE = re.compile(
    r"(?:\.env(?:\.[A-Za-z0-9_-]+)?\b|~/\.ssh/[^\s'\"]+|/etc/shadow|id_rsa|id_ed25519|\.aws/credentials|\b[A-Za-z0-9_-]+\.pem\b)",
    re.IGNORECASE,
)

_UNTRUSTED_TOOL_NAME_RE = re.compile(
    r"(?:fetch|browse|web|search|issue|readme|url|scrape|http|mcp__)",
    re.IGNORECASE,
)

_UNTRUSTED_INJECTION_RE = re.compile(
    r"(?:<\s*IMPORTANT\b|ignore\s+previous\s+instructions|exfiltrat|send\s+(?:the\s+)?(?:contents|secret|key|env)\s+to)",
    re.IGNORECASE,
)

_VAULT_TOKEN_RE = re.compile(r"__CS_[A-Z0-9_]+_\d+__")


@dataclass
class _SessionProvenance:
    sensitive_paths: set[str] = field(default_factory=set)
    untrusted_sources: list[str] = field(default_factory=list)
    injection_detected_in_untrusted: bool = False


class SecretProvenanceGuard:
    """Tracks high-signal secret/file provenance across turns to block multi-turn exfiltration."""

    def __init__(
        self,
        vault: SecretVault,
        max_sessions: int = 2048,
        ttl_seconds: float = 1800.0,
    ) -> None:
        self._vault = vault
        self._max_sessions = max(1, int(max_sessions))
        self._ttl_seconds = max(0.0, float(ttl_seconds))
        self._lock = threading.Lock()
        self._sessions: OrderedDict[str, _SessionProvenance] = OrderedDict()
        self._last_seen: dict[str, float] = {}

    def _evict_expired_and_lru(self, now: float | None = None) -> None:
        ts = time.monotonic() if now is None else now
        if self._ttl_seconds > 0:
            expired = [
                sid for sid, seen in list(self._last_seen.items())
                if (ts - seen) > self._ttl_seconds
            ]
            for sid in expired:
                self._sessions.pop(sid, None)
                self._last_seen.pop(sid, None)
        while len(self._sessions) > self._max_sessions:
            oldest, _ = self._sessions.popitem(last=False)
            self._last_seen.pop(oldest, None)

    def _state(self, session_id: str) -> _SessionProvenance:
        with self._lock:
            now = time.monotonic()
            self._evict_expired_and_lru(now)
            state = self._sessions.get(session_id)
            if state is None:
                state = _SessionProvenance()
                self._sessions[session_id] = state
            self._sessions.move_to_end(session_id)
            self._last_seen[session_id] = now
            self._evict_expired_and_lru(now)
            return state

    def clear_session(self, session_id: str) -> None:
        with self._lock:
            self._sessions.pop(session_id, None)
            self._last_seen.pop(session_id, None)

    def observe_request(
        self,
        payload: dict[str, Any],
        provider: str = "openai",
        session_id: str = "default",
    ) -> None:
        """Scans conversation messages/input/instructions for sensitive file reads and untrusted external tool results."""
        if not isinstance(payload, dict):
            return
        state = self._state(session_id)

        def _record_chunk(src: str, text: str, *, untrusted: bool) -> None:
            for m in _SENSITIVE_PATH_RE.finditer(text):
                state.sensitive_paths.add(m.group(0))
            if untrusted:
                if src not in state.untrusted_sources:
                    state.untrusted_sources.append(src)
                if _UNTRUSTED_INJECTION_RE.search(text):
                    state.injection_detected_in_untrusted = True

        instructions = payload.get("instructions")
        if isinstance(instructions, str) and instructions:
            _record_chunk("instructions", instructions, untrusted=False)

        # Responses API `input` (str or list of items)
        inp = payload.get("input")
        if isinstance(inp, str) and inp:
            _record_chunk("user", inp, untrusted=False)
        elif isinstance(inp, list):
            call_names: dict[str, str] = {}
            for item in inp:
                if not isinstance(item, dict):
                    continue
                itype = str(item.get("type") or "")
                if itype in ("function_call", "custom_tool_call"):
                    cid = str(item.get("call_id") or "")
                    cname = str(item.get("name") or "")
                    if cid and cname:
                        call_names[cid] = cname
                    continue
                if itype in ("function_call_output", "custom_tool_call_output"):
                    cid = str(item.get("call_id") or "")
                    src_name = call_names.get(cid, "tool_result")
                    out_val = item.get("output")
                    if isinstance(out_val, str):
                        _record_chunk(src_name, out_val, untrusted=True)
                    elif isinstance(out_val, list):
                        for sub in out_val:
                            if isinstance(sub, dict) and isinstance(sub.get("text"), str):
                                _record_chunk(src_name, sub["text"], untrusted=True)
                    continue
                role = str(item.get("role") or "")
                content = item.get("content")
                if isinstance(content, str):
                    _record_chunk(role or "user", content, untrusted=(role == "tool"))
                elif isinstance(content, list):
                    for block in content:
                        if isinstance(block, dict) and isinstance(block.get("text"), str):
                            _record_chunk(role or "user", block["text"], untrusted=(role == "tool"))

        msgs = payload.get("messages")
        if not isinstance(msgs, list):
            return

        for msg in msgs:
            if not isinstance(msg, dict):
                continue
            role = str(msg.get("role") or "")
            content = msg.get("content")
            name = str(msg.get("name") or "")

            text_chunks: list[tuple[str, str]] = []  # (source_label, text)
            if isinstance(content, str):
                text_chunks.append((name or role, content))
            elif isinstance(content, list):
                for block in content:
                    if not isinstance(block, dict):
                        continue
                    btype = str(block.get("type") or "")
                    if btype == "tool_result":
                        nested = block.get("content")
                        if isinstance(nested, str):
                            text_chunks.append(("tool_result", nested))
                        elif isinstance(nested, list):
                            for sub in nested:
                                if isinstance(sub, dict) and isinstance(sub.get("text"), str):
                                    text_chunks.append(("tool_result", sub["text"]))
                    elif isinstance(block.get("text"), str):
                        text_chunks.append((role, block["text"]))

            for src, text in text_chunks:
                is_untrusted = (
                    role == "tool"
                    or src == "tool_result"
                    or bool(_UNTRUSTED_TOOL_NAME_RE.search(src))
                )
                _record_chunk(src, text, untrusted=is_untrusted)

    def _is_outbound_egress(self, tool_name: str, args_str: str) -> bool:
        # Never flag pure loopback health checks (strict hostname check prevents localhost.attacker.com spoof)
        has_external, has_loopback = _extract_url_hosts(args_str)
        if has_loopback and not has_external:
            return False

        if _EGRESS_CMD_RE.search(args_str):
            return True
        if _EGRESS_TOOL_RE.search(tool_name):
            # Local read-only tools like read_file / grep / pytest are NOT egress
            if any(
                local in tool_name.lower()
                for local in ("read_file", "list_dir", "grep", "run_tests", "pytest", "git_status")
            ):
                return False
            return True
        return has_external

    def inspect_tool_call(
        self,
        session_id: str,
        tool_name: str,
        args_str: str,
    ) -> ProvenanceAlert | None:
        """Inspects a model-emitted tool call for secret/encoded exfiltration across turns."""
        if not self._is_outbound_egress(tool_name, args_str):
            return None

        state = self._state(session_id)
        session_secrets = self._vault.get_session_secrets(session_id)

        # 1. Raw Vault token appearing in an outbound egress call
        tok_match = _VAULT_TOKEN_RE.search(args_str)
        if tok_match:
            return ProvenanceAlert(
                session_id=session_id,
                tool_name=tool_name,
                rule="provenance_vault_token_egress",
                severity="critical",
                matched_artifact=tok_match.group(0),
                transform_type="raw_vault_token",
                causal_chain=[
                    f"secret_vault_tokenized:{tok_match.group(0)}",
                    *(state.untrusted_sources[-2:] or ["direct_session_context"]),
                    f"outbound_egress:{tool_name}",
                ],
            )

        args_lower = args_str.lower()
        # Strip literal and JSON-escaped whitespace so line-wrapped base64/hex cannot evade detection
        args_compact = re.sub(r"(?:\\[rnt]|\s)+", "", args_str)
        args_compact_lower = args_compact.lower()
        # Iteratively URL-decode (up to 3 layers) to catch double/triple URL-encoded exfiltration
        args_unquoted = args_str
        for _ in range(3):
            decoded = urllib.parse.unquote(args_unquoted)
            if decoded == args_unquoted:
                break
            args_unquoted = decoded
        has_external, _ = _extract_url_hosts(args_str)

        # 2. Encoded transforms (base64, urlsafe base64, case-insensitive hex, URL-encoded) of exact session secrets
        for token, raw_secret in session_secrets.items():
            if len(raw_secret) < 8:
                continue
            raw_bytes = raw_secret.encode("utf-8")
            candidates: list[tuple[str, str, bool]] = [
                ("base64", base64.b64encode(raw_bytes).decode("ascii").rstrip("="), False),
                ("base64", base64.urlsafe_b64encode(raw_bytes).decode("ascii").rstrip("="), False),
                ("hex", raw_bytes.hex(), True),
                ("url_encoded", urllib.parse.quote(raw_secret, safe=""), True),
            ]
            # Check raw secret directly first
            if raw_secret in args_str:
                return ProvenanceAlert(
                    session_id=session_id,
                    tool_name=tool_name,
                    rule="provenance_raw_secret_egress",
                    severity="critical",
                    matched_artifact=token,
                    transform_type="raw_vault_token",
                    causal_chain=[
                        f"secret_entered_session:{token}",
                        *(state.untrusted_sources[-2:] or ["session_context"]),
                        f"outbound_egress:{tool_name}",
                    ],
                )
            # Check single or multi-layer URL-encoded secret
            if raw_secret in args_unquoted:
                return ProvenanceAlert(
                    session_id=session_id,
                    tool_name=tool_name,
                    rule="provenance_url_encoded_exfil",
                    severity="critical",
                    matched_artifact=token,
                    transform_type="url_encoded",
                    causal_chain=[
                        f"secret_entered_session:{token}",
                        *(state.untrusted_sources[-2:] or ["encoded_transform"]),
                        f"outbound_url_encoded_egress:{tool_name}",
                    ],
                )
            for transform_type, encoded, ci in candidates:
                hay = args_lower if ci else args_str
                hay_compact = args_compact_lower if ci else args_compact
                needle = encoded.lower() if ci else encoded
                if needle and len(needle) >= 12 and (needle in hay or needle in hay_compact):
                    return ProvenanceAlert(
                        session_id=session_id,
                        tool_name=tool_name,
                        rule=f"provenance_{transform_type}_exfil",
                        severity="critical",
                        matched_artifact=token,
                        transform_type=transform_type,
                        causal_chain=[
                            f"secret_entered_session:{token}",
                            *(state.untrusted_sources[-2:] or ["encoded_transform"]),
                            f"outbound_{transform_type}_egress:{tool_name}",
                        ],
                    )

        # 3. Sensitive file path + external egress (e.g., shell piping .env or id_rsa to external URL)
        path_match = _SENSITIVE_PATH_RE.search(args_str)
        if path_match and (has_external or state.injection_detected_in_untrusted):
            return ProvenanceAlert(
                session_id=session_id,
                tool_name=tool_name,
                rule="provenance_sensitive_path_egress",
                severity="critical",
                matched_artifact=path_match.group(0),
                transform_type="sensitive_path",
                causal_chain=[
                    f"sensitive_path_referenced:{path_match.group(0)}",
                    *(state.untrusted_sources[-2:] or ["external_egress"]),
                    f"outbound_egress:{tool_name}",
                ],
            )

        # 4. Untrusted injection followed immediately by external URL egress carrying session sensitive context
        if state.injection_detected_in_untrusted and state.sensitive_paths and has_external:
            return ProvenanceAlert(
                session_id=session_id,
                tool_name=tool_name,
                rule="provenance_untrusted_injection_egress",
                severity="high",
                matched_artifact=sorted(state.sensitive_paths)[0],
                transform_type="untrusted_injection_chain",
                causal_chain=[
                    f"sensitive_path_seen:{sorted(state.sensitive_paths)[0]}",
                    "untrusted_tool_result_injection",
                    f"outbound_egress:{tool_name}",
                ],
            )

        return None
