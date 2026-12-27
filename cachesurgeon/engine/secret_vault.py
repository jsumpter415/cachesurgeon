"""Reversible Secret & PII Egress Firewall for autonomous coding agents."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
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
    (
        "http_basic_auth_url",
        re.compile(
            r"\bhttps?://[^\s'\"<>@/:]+:(?!__CS_[A-Z0-9_]+_\d+__@)[^\s'\"<>@/]{4,}@[^\s'\"<>/?#]+"
        ),
    ),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{16,}\b")),
    (
        "url_query_secret",
        re.compile(
            r"(?<=[?&])(?:access_token|api_key|apikey|client_secret|auth_token|private_token|refresh_token)"
            r"=(?!__CS_[A-Z0-9_]+_\d+__(?![A-Za-z0-9._~%-]))[A-Za-z0-9._~%-]{12,}",
            re.IGNORECASE,
        ),
    ),
    (
        "bearer_auth_header",
        re.compile(
            r"\b(?:Authorization|Proxy-Authorization)\s*[:=]\s*Bearer\s+"
            r"(?!__CS_[A-Z0-9_]+_\d+__(?![A-Za-z0-9._~+/=-]))[A-Za-z0-9._~+/=-]{16,}(?![A-Za-z0-9._~+/=-])",
            re.IGNORECASE,
        ),
    ),
]

PII_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
]

_VAULT_TOKEN_RE = re.compile(r"__CS_[A-Z0-9_]+_\d+__")

_PRESERVED_KEYS = frozenset(
    ("role", "type", "model", "name", "id", "tool_call_id", "call_id", "status", "encrypted_content", "signature")
)
_EMAIL_PRE_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._%+-")
_MIN_MATCH_LEN = 6  # Shortest possible match across all patterns (e.g. a@b.cd)
_CLEAN_CACHE_MIN_LEN = 64
_CLEAN_CACHE_MAX_ENTRIES = 4096


def _has_ssn_candidate(text: str) -> bool:
    """Fast C-level prefilter for \\b\\d{3}-\\d{2}-\\d{4}\\b (zero false negatives)."""
    n = len(text)
    idx = text.find("-", 3)
    while idx != -1 and idx + 7 < n:
        if text[idx + 3] == "-" and text[idx - 1].isdigit() and text[idx + 1].isdigit():
            return True
        idx = text.find("-", idx + 1)
    return False


def _has_email_candidate(text: str) -> bool:
    """Fast C-level prefilter for email addresses; skips Python/JSDoc @decorators."""
    idx = text.find("@", 1)
    while idx != -1:
        if text[idx - 1] in _EMAIL_PRE_CHARS:
            return True
        idx = text.find("@", idx + 1)
    return False


# Sound literal/structural prefilters that bypass Python's \b-anchored regex scans on clean text.
_PATTERN_PREFILTERS: dict[str, Callable[[str], bool]] = {
    "pem_private_key": lambda s: "-----BEGIN " in s,
    "aws_access_key": lambda s: "IA" in s and ("AKIA" in s or "ASIA" in s),
    "anthropic_key": lambda s: "sk-ant-" in s,
    "stripe_key": lambda s: "_live_" in s or "_test_" in s or "whsec_" in s,
    "openai_or_stripe_key": lambda s: "sk-" in s,
    "google_api_key": lambda s: "AIza" in s,
    "github_token": lambda s: (
        "gh" in s and ("ghp_" in s or "gho_" in s or "ghu_" in s or "ghs_" in s or "ghr_" in s)
    ) or "github_pat_" in s,
    "gitlab_token": lambda s: "glpat-" in s,
    "resend_api_key": lambda s: "re_" in s,
    "pypi_token": lambda s: "pypi-AgEI" in s,
    "npm_token": lambda s: "npm_" in s,
    "huggingface_token": lambda s: "hf_" in s,
    "sendgrid_key": lambda s: "SG." in s,
    "jwt_token": lambda s: "eyJ" in s,
    "database_url": lambda s: "://" in s
    and "@" in s
    and ("postgres" in s or "mysql" in s or "mongodb" in s or "redis" in s),
    "http_basic_auth_url": lambda s: "://" in s and "@" in s and ("http://" in s or "https://" in s),
    "slack_token": lambda s: "xox" in s,
    "url_query_secret": lambda s: "=" in s and ("?" in s or "&" in s),
    "bearer_auth_header": lambda s: ("b" in s or "B" in s) and "bearer" in s.lower(),
    "ssn": _has_ssn_candidate,
    "email": _has_email_candidate,
}

_BUILTIN_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(SECRET_PATTERNS)
_BUILTIN_PII_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(PII_PATTERNS)
_BUILTIN_PATTERN_MAP: dict[str, re.Pattern[str]] = {
    cat: pat for cat, pat in (*_BUILTIN_SECRET_PATTERNS, *_BUILTIN_PII_PATTERNS)
}

_RuleEntry = tuple[str, re.Pattern[str], Callable[[str], bool] | None]
_RULES_LOCK = threading.Lock()
_RULES_SNAPSHOT: tuple[
    tuple[tuple[str, re.Pattern[str]], ...],
    tuple[tuple[str, re.Pattern[str]], ...],
    tuple[_RuleEntry, ...],
    bytes,
    tuple[_RuleEntry, ...],
    bytes,
    bool,
] | None = None


def _compute_rules_digest(rules: tuple[_RuleEntry, ...], redact_pii: bool) -> bytes:
    h = hashlib.blake2b(digest_size=16)
    h.update(b"\x01" if redact_pii else b"\x00")
    for cat, pat, _ in rules:
        h.update(cat.encode("utf-8", errors="surrogatepass"))
        h.update(b"\x00")
        h.update(pat.pattern.encode("utf-8", errors="surrogatepass"))
        h.update(b"\x00")
        h.update(pat.flags.to_bytes(4, "little", signed=False))
        h.update(b"\x00")
    return h.digest()


def _resolve_rules(redact_pii: bool) -> tuple[tuple[_RuleEntry, ...], bytes, bool]:
    """Resolves active regex/prefilter tuples and a cryptographic rule-version digest.

    Automatically bypasses stale prefilters and min-length fast-paths if callers
    customize or extend ``SECRET_PATTERNS`` / ``PII_PATTERNS`` at runtime.
    """
    global _RULES_SNAPSHOT
    sec_now = tuple(SECRET_PATTERNS)
    pii_now = tuple(PII_PATTERNS)
    snap = _RULES_SNAPSHOT
    if snap is None or snap[0] != sec_now or snap[1] != pii_now:
        with _RULES_LOCK:
            snap = _RULES_SNAPSHOT
            if snap is None or snap[0] != sec_now or snap[1] != pii_now:
                sec_rules = tuple(
                    (
                        cat,
                        pat,
                        _PATTERN_PREFILTERS.get(cat) if _BUILTIN_PATTERN_MAP.get(cat) == pat else None,
                    )
                    for cat, pat in sec_now
                )
                all_rules = sec_rules + tuple(
                    (
                        cat,
                        pat,
                        _PATTERN_PREFILTERS.get(cat) if _BUILTIN_PATTERN_MAP.get(cat) == pat else None,
                    )
                    for cat, pat in pii_now
                )
                sec_digest = _compute_rules_digest(sec_rules, False)
                all_digest = _compute_rules_digest(all_rules, True)
                use_min_len = sec_now == _BUILTIN_SECRET_PATTERNS and pii_now == _BUILTIN_PII_PATTERNS
                snap = (sec_now, pii_now, sec_rules, sec_digest, all_rules, all_digest, use_min_len)
                _RULES_SNAPSHOT = snap
    if redact_pii:
        return snap[4], snap[5], snap[6]
    return snap[2], snap[3], snap[6]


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
        # Bounded zero-plaintext BLAKE2b-128 caches of verified-clean strings for multi-turn speed.
        self._clean_digests_all: OrderedDict[bytes, None] = OrderedDict()
        self._clean_digests_secrets: OrderedDict[bytes, None] = OrderedDict()
        self._session_gen: dict[str, int] = {}
        self._clean_epoch: int = 0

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
        self._session_gen[session_id] = self._session_gen.get(session_id, 0) + 1
        if len(self._session_gen) > _CLEAN_CACHE_MAX_ENTRIES:
            self._clean_digests_all.clear()
            self._clean_digests_secrets.clear()
            self._session_gen.clear()
            self._clean_epoch += 1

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

    def _clean_digest(self, session_id: str, text: str, rules_digest: bytes | None = None) -> bytes:
        if rules_digest is None:
            _, rules_digest, _ = _resolve_rules(True)
        with self._lock:
            epoch = self._clean_epoch
            gen = self._session_gen.get(session_id, 0)
        h = hashlib.blake2b(key=self._instance_salt, digest_size=16)
        h.update(epoch.to_bytes(8, "little", signed=False))
        h.update(gen.to_bytes(8, "little", signed=False))
        h.update(rules_digest)
        h.update(session_id.encode("utf-8", errors="surrogatepass"))
        h.update(b"\x00")
        h.update(text.encode("utf-8", errors="surrogatepass"))
        return h.digest()

    def _is_known_clean(self, digest: bytes, redact_pii: bool) -> bool:
        with self._lock:
            if digest in self._clean_digests_all:
                self._clean_digests_all.move_to_end(digest)
                return True
            if not redact_pii and digest in self._clean_digests_secrets:
                self._clean_digests_secrets.move_to_end(digest)
                return True
            return False

    def _remember_clean(self, digest: bytes, redact_pii: bool) -> None:
        cache = self._clean_digests_all if redact_pii else self._clean_digests_secrets
        with self._lock:
            cache[digest] = None
            cache.move_to_end(digest)
            if len(cache) > _CLEAN_CACHE_MAX_ENTRIES:
                cache.popitem(last=False)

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
        rules, rules_digest, use_min_len = _resolve_rules(redact_pii)
        if use_min_len and len(text) < _MIN_MATCH_LEN:
            return text

        is_dry_run = _raw_map is not None
        digest: bytes | None = None
        if len(text) >= _CLEAN_CACHE_MIN_LEN:
            digest = self._clean_digest(session_id, text, rules_digest)
            if self._is_known_clean(digest, redact_pii):
                return text

        out = text
        found_any = False
        for category, pattern, prefilter in rules:
            if prefilter is not None and not prefilter(out):
                continue

            def _replace(match: re.Match[str], cat: str = category) -> str:
                nonlocal found_any
                raw_val = match.group(0)
                if _VAULT_TOKEN_RE.fullmatch(raw_val):
                    return raw_val
                found_any = True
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

        if digest is not None and not found_any and not is_dry_run:
            self._remember_clean(digest, redact_pii)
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

        findings: list[SecretFinding] = []
        if dry_run:
            with self._lock:
                raw_map = dict(self._raw_to_token.get(session_id, {}))
                tok_map = dict(self._token_to_raw.get(session_id, {}))
                counter = [self._counters.get(session_id, 0)]
        else:
            raw_map = tok_map = counter = None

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
                new_list: list[Any] | None = None
                for i, item in enumerate(node):
                    new_item = _walk(item)
                    if new_item is not item:
                        if new_list is None:
                            new_list = list(node)
                        new_list[i] = new_item
                return new_list if new_list is not None else node
            if isinstance(node, dict):
                new_dict: dict[Any, Any] | None = None
                for k, v in node.items():
                    if k in _PRESERVED_KEYS:
                        continue
                    new_v = _walk(v)
                    if new_v is not v:
                        if new_dict is None:
                            new_dict = dict(node)
                        new_dict[k] = new_v
                return new_dict if new_dict is not None else node
            return node

        out: dict[str, Any] | None = None
        for field_name in ("messages", "system", "input", "instructions", "contents", "systemInstruction", "system_instruction"):
            if field_name in payload:
                orig_val = payload[field_name]
                new_val = _walk(orig_val)
                if new_val is not orig_val:
                    if out is None:
                        out = dict(payload)
                    out[field_name] = new_val

        if mode == "redact" and not dry_run:
            # In permanent redaction mode, drop the reverse lookup so tokens cannot be re-hydrated
            with self._lock:
                self._token_to_raw.pop(session_id, None)

        return (out if out is not None else dict(payload)), SecretRedactionReport(findings=findings)

    def rehydrate_text(self, text: str, session_id: str, *, json_escape: bool = False) -> str:
        """Restores opaque vault tokens back to original values when reversible mode is enabled."""
        if "__CS_" not in text:
            return text
        with self._lock:
            raw_mapping = self._token_to_raw.get(session_id)
            mapping = dict(raw_mapping) if raw_mapping else None
        if not mapping:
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
        with self._lock:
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
