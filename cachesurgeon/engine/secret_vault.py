"""Reversible Secret & PII Egress Firewall for autonomous coding agents."""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import re
import secrets
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class SecretFinding:
    category: str
    token: str
    value_hash: str


@dataclass
class SecretRedactionReport:
    findings: list[SecretFinding] = field(default_factory=list)

    @property
    def count(self) -> int:
        return len(self.findings)

    @property
    def categories(self) -> list[str]:
        return sorted({f.category for f in self.findings})


SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("pem_private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z0-9 ]*PRIVATE KEY-----")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("stripe_key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{20,}\b|\bwhsec_[0-9A-Za-z]{24,}\b")),
    ("openai_or_stripe_key", re.compile(r"\b(?:sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,})\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{24,}\b")),
    ("gitlab_token", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b")),
    ("resend_api_key", re.compile(r"\bre_(?=[A-Za-z0-9_]*[A-Z])(?=[A-Za-z0-9_]*[0-9])[A-Za-z0-9_]{24,}\b")),
    ("pypi_token", re.compile(r"\bpypi-AgEI[A-Za-z0-9_-]{50,}\b")),
    ("npm_token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("huggingface_token", re.compile(r"\bhf_[A-Za-z0-9]{30,}\b")),
    ("sendgrid_key", re.compile(r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b")),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("database_url", re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^\s'\"<>]+:[^\s'\"<>]+@[^\s'\"<>]+")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{16,}\b")),
]

PII_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
]

_VAULT_TOKEN_RE = re.compile(r"__CS_[A-Z0-9_]+_\d+__")


_PRESERVED_KEYS = frozenset(
    ("role", "type", "model", "name", "id", "tool_call_id", "call_id", "status", "encrypted_content", "signature")
)


class SecretVault:
    """Scrubs credentials & PII from outbound payloads and optionally re-hydrates opaque tokens."""

    def __init__(self, max_sessions: int = 2048, ttl_seconds: float = 1800.0) -> None:
        self._max_sessions = max(1, int(max_sessions))
        self._ttl_seconds = max(0.0, float(ttl_seconds))
        self._lock = threading.Lock()
        self._instance_salt = secrets.token_bytes(16)
        # Per-session reversible maps: session_id -> {token: raw_secret}, {raw_secret: token}
        self._token_to_raw: OrderedDict[str, dict[str, str]] = OrderedDict()
        self._raw_to_token: OrderedDict[str, dict[str, str]] = OrderedDict()
        self._counters: dict[str, int] = {}
        self._last_seen: dict[str, float] = {}

    def _evict_expired_and_lru(self, now: float | None = None) -> None:
        ts = time.monotonic() if now is None else now
        if self._ttl_seconds > 0:
            expired = [
                sid for sid, seen in list(self._last_seen.items())
                if (ts - seen) > self._ttl_seconds
            ]
            for sid in expired:
                self._drop_session_unlocked(sid)
        while len(self._raw_to_token) > self._max_sessions:
            oldest, _ = self._raw_to_token.popitem(last=False)
            self._drop_session_unlocked(oldest)
        while len(self._token_to_raw) > self._max_sessions:
            oldest, _ = self._token_to_raw.popitem(last=False)
            self._drop_session_unlocked(oldest)

    def _drop_session_unlocked(self, session_id: str) -> None:
        self._token_to_raw.pop(session_id, None)
        self._raw_to_token.pop(session_id, None)
        self._counters.pop(session_id, None)
        self._last_seen.pop(session_id, None)

    def _session_salt(self, session_id: str) -> str:
        return hmac.new(self._instance_salt, session_id.encode("utf-8"), hashlib.sha256).hexdigest()[:6].upper()

    def _mint_token(self, session_id: str, category: str, raw_value: str) -> str:
        with self._lock:
            now = time.monotonic()
            self._evict_expired_and_lru(now)
            raw_map = self._raw_to_token.setdefault(session_id, {})
            self._raw_to_token.move_to_end(session_id)
            self._last_seen[session_id] = now
            if raw_value in raw_map:
                return raw_map[raw_value]
            idx = self._counters.get(session_id, 0) + 1
            self._counters[session_id] = idx
            cat_tag = category.upper()[:16]
            salt = self._session_salt(session_id)
            token = f"__CS_{cat_tag}_{salt}_{idx:02d}__"
            raw_map[raw_value] = token
            tok_map = self._token_to_raw.setdefault(session_id, {})
            tok_map[token] = raw_value
            self._token_to_raw.move_to_end(session_id)
            self._evict_expired_and_lru(now)
            return token

    def scrub_text(
        self,
        text: str,
        session_id: str,
        redact_pii: bool = True,
        findings: list[SecretFinding] | None = None,
        *,
        _raw_map: dict[str, str] | None = None,
        _tok_map: dict[str, str] | None = None,
        _counter: list[int] | None = None,
    ) -> str:
        patterns = list(SECRET_PATTERNS) + (list(PII_PATTERNS) if redact_pii else [])
        out = text
        for category, pattern in patterns:
            def _replace(match: re.Match[str], cat: str = category) -> str:
                raw_val = match.group(0)
                if _VAULT_TOKEN_RE.fullmatch(raw_val):
                    return raw_val
                if _raw_map is not None and _tok_map is not None and _counter is not None:
                    if raw_val in _raw_map:
                        token = _raw_map[raw_val]
                    else:
                        _counter[0] += 1
                        cat_tag = cat.upper()[:16]
                        salt = self._session_salt(session_id)
                        token = f"__CS_{cat_tag}_{salt}_{_counter[0]:02d}__"
                        _raw_map[raw_val] = token
                        _tok_map[token] = raw_val
                else:
                    token = self._mint_token(session_id, cat, raw_val)
                if findings is not None:
                    findings.append(
                        SecretFinding(
                            category=cat,
                            token=token,
                            value_hash=hashlib.sha256(raw_val.encode("utf-8")).hexdigest()[:12],
                        )
                    )
                return token

            out = pattern.sub(_replace, out)
        return out

    def scrub_payload(
        self,
        payload: dict[str, Any],
        session_id: str = "default",
        mode: str = "reversible",
        redact_pii: bool = True,
        dry_run: bool = False,
    ) -> tuple[dict[str, Any], SecretRedactionReport]:
        if mode == "off":
            return payload, SecretRedactionReport()

        out = copy.deepcopy(payload)
        findings: list[SecretFinding] = []
        raw_map = dict(self._raw_to_token.get(session_id, {})) if dry_run else None
        tok_map = dict(self._token_to_raw.get(session_id, {})) if dry_run else None
        counter = [self._counters.get(session_id, 0)] if dry_run else None

        def _walk(node: Any) -> Any:
            if isinstance(node, str):
                return self.scrub_text(
                    node,
                    session_id,
                    redact_pii=redact_pii,
                    findings=findings,
                    _raw_map=raw_map,
                    _tok_map=tok_map,
                    _counter=counter,
                )
            if isinstance(node, list):
                return [_walk(item) for item in node]
            if isinstance(node, dict):
                return {
                    k: (v if k in _PRESERVED_KEYS else _walk(v))
                    for k, v in node.items()
                }
            return node

        for field_name in ("messages", "system", "input", "instructions"):
            if field_name in out:
                out[field_name] = _walk(out[field_name])

        if mode == "redact" and not dry_run:
            # In permanent redaction mode, drop the reverse lookup so tokens cannot be re-hydrated
            self._token_to_raw.pop(session_id, None)

        return out, SecretRedactionReport(findings=findings)

    def rehydrate_text(self, text: str, session_id: str, *, json_escape: bool = False) -> str:
        """Restores opaque vault tokens back to original values when reversible mode is enabled."""
        mapping = self._token_to_raw.get(session_id)
        if not mapping or "__CS_" not in text:
            return text

        def _sub(match: re.Match[str]) -> str:
            tok = match.group(0)
            if tok not in mapping:
                return tok
            raw = mapping[tok]
            if json_escape:
                return json.dumps(raw, ensure_ascii=False)[1:-1]
            return raw

        return _VAULT_TOKEN_RE.sub(_sub, text)

    def get_session_secrets(self, session_id: str) -> dict[str, str]:
        """Returns in-memory {token: raw_secret} map for Sentinel provenance inspection (never persisted)."""
        raw_map = self._raw_to_token.get(session_id)
        if not raw_map:
            return {}
        return {token: raw for raw, token in raw_map.items()}

    def has_session_tokens(self, session_id: str) -> bool:
        """Returns True if the session has active reversible tokens in the vault."""
        with self._lock:
            self._evict_expired_and_lru()
            return bool(self._token_to_raw.get(session_id))

    def clear_session(self, session_id: str) -> None:
        with self._lock:
            self._drop_session_unlocked(session_id)


class StreamRehydrator:
    """Sliding-window SSE token re-hydrator handling vault tokens split across tiny chunks."""

    MAX_TOKEN_LEN = 48

    def __init__(self, vault: SecretVault, session_id: str, *, json_escape: bool = False) -> None:
        self._vault = vault
        self._session_id = session_id
        self._json_escape = json_escape
        self._pending = ""

    def feed(self, chunk: str) -> str:
        combined = self._pending + chunk
        # Keep any trailing partial `__CS_...` sequence buffered until complete or bounded
        marker_idx = combined.rfind("__CS")
        if marker_idx == -1:
            # Check for tiny partial prefix like "_", "__", "__C" at the very tail
            for tail_len in (3, 2, 1):
                if combined.endswith("__CS"[:tail_len]):
                    self._pending = combined[-tail_len:]
                    return self._vault.rehydrate_text(
                        combined[:-tail_len], self._session_id, json_escape=self._json_escape
                    )
            self._pending = ""
            return self._vault.rehydrate_text(combined, self._session_id, json_escape=self._json_escape)

        tail = combined[marker_idx:]
        if _VAULT_TOKEN_RE.search(tail) or len(tail) > self.MAX_TOKEN_LEN or "\n" in tail:
            self._pending = ""
            return self._vault.rehydrate_text(combined, self._session_id, json_escape=self._json_escape)

        self._pending = tail
        return self._vault.rehydrate_text(
            combined[:marker_idx], self._session_id, json_escape=self._json_escape
        )

    def flush(self) -> str:
        if not self._pending:
            return ""
        rest = self._vault.rehydrate_text(
            self._pending, self._session_id, json_escape=self._json_escape
        )
        self._pending = ""
        return rest
