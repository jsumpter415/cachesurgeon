#!/usr/bin/env python3
"""Reproducible SecretVault throughput benchmark comparing v0.3.4 vs v0.3.3 baseline.

Measures realistic mixed workloads:
1. 67 KB clean coding-agent conversation (41 messages, 25 tools) — cold & multi-turn (+1 msg)
2. 160 KB Python code payload (@decorators, https:// URLs, --cli-flags) — cold & multi-turn
3. Single-secret prompt inside a multi-turn agent payload
4. Dense multi-secret nested JSON payload (multiple secret families + PII)
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
import time
from typing import Any

from cachesurgeon.engine.secret_vault import (
    _PRESERVED_KEYS,
    _VAULT_TOKEN_RE,
    PII_PATTERNS,
    SECRET_PATTERNS,
    SecretFinding,
    SecretRedactionReport,
    SecretVault,
)


class _BaselineV033Vault(SecretVault):
    """Exact pre-PR-#3 SecretVault behavior: copy.deepcopy + unprefiltered 18-regex scan."""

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

        def _walk(node: Any) -> Any:
            if isinstance(node, str):
                return self.scrub_text(node, session_id, redact_pii=redact_pii, findings=findings)
            if isinstance(node, list):
                return [_walk(item) for item in node]
            if isinstance(node, dict):
                return {k: (v if k in _PRESERVED_KEYS else _walk(v)) for k, v in node.items()}
            return node

        for field_name in ("messages", "system", "input", "instructions"):
            if field_name in out:
                out[field_name] = _walk(out[field_name])
        if mode == "redact" and not dry_run:
            self._token_to_raw.pop(session_id, None)
        return out, SecretRedactionReport(findings=findings)


def _build_agent_payload(msg_count: int = 41, tool_count: int = 25) -> dict[str, Any]:
    tools = [
        {
            "type": "function",
            "function": {
                "name": f"tool_{i:02d}",
                "description": f"Execute deterministic diagnostic check {i} across workspace files.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "path": {"type": "string"},
                        "flags": {"type": "array", "items": {"type": "string"}},
                    },
                    "required": ["path"],
                },
            },
        }
        for i in range(tool_count)
    ]
    turn_body = (
        "Reviewed cachesurgeon/proxy/server.py and verified telemetry ledger counters, "
        "prefix canonicalization invariants, and SSE stream framing behavior across runs. "
    ) * 8
    messages = [{"role": "system", "content": "You are a careful software engineering assistant. " * 12}]
    for i in range(msg_count - 1):
        role = "user" if i % 2 == 0 else "assistant"
        messages.append({"role": role, "content": f"Turn {i}: {turn_body}"})
    return {"model": "claude-sonnet-4", "tools": tools, "messages": messages}


def _build_python_payload() -> dict[str, Any]:
    code_block = (
        "@dataclass(frozen=True)\n"
        "@lru_cache(maxsize=256)\n"
        "def fetch_metrics(endpoint: str = 'https://api.example.org/v2/status --timeout 10') -> dict:\n"
        "    # Check flags --strict --json and decorator syntax @router.get('/health')\n"
        "    return {'url': endpoint, 'ok': True}\n\n"
    ) * 32
    messages = [{"role": "user", "content": f"Chunk {i}:\n{code_block}"} for i in range(20)]
    return {"model": "claude-sonnet-4", "messages": messages}


def _build_single_secret_payload() -> dict[str, Any]:
    base = _build_agent_payload(msg_count=20, tool_count=10)
    secret = "sk-proj-" + "AbCdEfGhIjKlMnOpQrStUvWx1234"
    base["messages"].append({"role": "user", "content": f"Please rotate API token {secret} in staging."})
    return base


def _build_dense_secret_payload() -> dict[str, Any]:
    secrets_block = json.dumps(
        {
            "aws": "AKIA" + "IOSFODNN7EXAMPLE",
            "anthropic": "sk-ant-" + "api03-AbCdEfGhIjKlMnOpQrStUvWxYz012345",
            "google": "AIza" + "SyDaGmWKa4JsXZ-HjUFqISspk0123456789",
            "github": "ghp_" + "1234567890abcdefghijklmnop",
            "slack": "xoxb-" + "123456789012-abcdef0123456789",
            "db": "postgresql://admin:secretpass@db.internal:5432/prod",
            "ssn": "123-45-6789",
            "email": "oncall+alerts@example.org",
            "jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
        }
    )
    return {
        "model": "claude-sonnet-4",
        "messages": [
            {"role": "system", "content": "Analyze deployment config safely."},
            {"role": "user", "content": [{"type": "text", "text": f"Payload {i}: {secrets_block}"} for i in range(6)]},
        ],
    }


def _bench(fn, runs: int = 30) -> float:
    fn()
    t0 = time.perf_counter()
    for _ in range(runs):
        fn()
    return ((time.perf_counter() - t0) / runs) * 1000.0


def main() -> None:
    runs = 30
    base_vault = _BaselineV033Vault()

    agent_payload = _build_agent_payload()
    py_payload = _build_python_payload()
    single_payload = _build_single_secret_payload()
    dense_payload = _build_dense_secret_payload()

    agent_kb = len(json.dumps(agent_payload).encode("utf-8")) // 1024
    py_kb = len(json.dumps(py_payload).encode("utf-8")) // 1024
    single_kb = len(json.dumps(single_payload).encode("utf-8")) // 1024
    dense_kb = len(json.dumps(dense_payload).encode("utf-8")) // 1024

    def _run_cold(payload: dict[str, Any], name: str) -> tuple[float, float]:
        b_ms = _bench(lambda: base_vault.scrub_payload(payload, session_id=f"b-{name}", redact_pii=True), runs)
        f_ms = _bench(lambda: SecretVault().scrub_payload(payload, session_id=f"f-{name}", redact_pii=True), runs)
        return b_ms, f_ms

    def _run_multiturn(payload: dict[str, Any], name: str) -> float:
        v = SecretVault()
        v.scrub_payload(payload, session_id=f"mt-{name}", redact_pii=True)
        next_turn = dict(payload)
        next_turn["messages"] = [*payload["messages"], {"role": "user", "content": "New turn: summarize the status."}]
        return _bench(lambda: v.scrub_payload(next_turn, session_id=f"mt-{name}", redact_pii=True), runs)

    b_agent, c_agent = _run_cold(agent_payload, "agent")
    m_agent = _run_multiturn(agent_payload, "agent")

    b_py, c_py = _run_cold(py_payload, "py")
    m_py = _run_multiturn(py_payload, "py")

    b_single, c_single = _run_cold(single_payload, "single")
    m_single = _run_multiturn(single_payload, "single")

    b_dense, c_dense = _run_cold(dense_payload, "dense")

    print(f"Benchmark ({runs}-run mean):\n")
    print("| Workload | v0.3.3 Baseline | v0.3.4 Cold | v0.3.4 Multi-turn | Speedup (Cold / Multi-turn) |")
    print("|---|---:|---:|---:|---:|")
    print(f"| Clean agent payload ({agent_kb} KB, 41 msgs, 25 tools) | `{b_agent:.3f} ms` | `{c_agent:.3f} ms` | **`{m_agent:.3f} ms`** | **{b_agent / c_agent:.1f}x / {b_agent / m_agent:.1f}x** |")
    print(f"| Python code payload ({py_kb} KB, `@decorators`, `https://`, `--flags`) | `{b_py:.3f} ms` | `{c_py:.3f} ms` | **`{m_py:.3f} ms`** | **{b_py / c_py:.1f}x / {b_py / m_py:.1f}x** |")
    print(f"| Single-secret mixed payload ({single_kb} KB, 21 msgs) | `{b_single:.3f} ms` | `{c_single:.3f} ms` | **`{m_single:.3f} ms`** | **{b_single / c_single:.1f}x / {b_single / m_single:.1f}x** |")
    print(f"| Dense multi-secret nested JSON ({dense_kb} KB, 54 matches) | `{b_dense:.3f} ms` | `{c_dense:.3f} ms` | — | **{b_dense / c_dense:.1f}x** |")


if __name__ == "__main__":
    main()
