"""Enterprise Deterministic Governance, Refusal-Resilient Failover & Ed25519 Attestation.

Solves two concrete enterprise pain points for security teams & regulated orgs:
1. Refusal-Resilient Failover: When an upstream cloud model returns a false-positive
   safeguard/content-filter HTTP 400/403 (e.g. Anthropic `[cyber]` / `invalid_request`
   during authorized MITRE ATT&CK defensive research), CacheSurgeon intercepts the error
   before it crashes the coding-agent subagent and fails over cleanly to the org's
   authorized fallback model (alternate cloud tier or private VPC/Ollama model).
2. Offline Ed25519 Governance Attestation: Exports a tamper-evident compliance bundle
   proving active policy hash, pinned/quarantined MCP tools, zero-FP verifier results,
   and blocked exfiltration/destructive counts with zero raw secrets persisted.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from cachesurgeon.config import GuardrailPolicy

_SAFEGUARD_MARKERS_RE = re.compile(
    r"(?:safeguards?\s+flagged|flagged\s+this\s+session|\[cyber\]|content[_\s-]?filter|"
    r"usage\s+policy|acceptable\s+use\s+policy|anthropic\.com/legal/aup|"
    r"try\s+a\s+different\s+model|policy[_\s-]?violation|safety[_\s-]?system|"
    r"general[_\s-]?harms|request\s+blocked|blocked\s+by\s+policy|"
    r"invalid[_\s]+prompt|prohibited[_\s-]+actions?|apiRefusalCategory|"
    r"\[?cryptanalysis\]?|"
    r"cybersecurity\s+(?:risk|request|safety|safeguard|warning|block)|"
    r"reasoning[_\s-]+extraction|cyber[_\s-]+policy|\[bio\]|"
    r"\bbio(?:security|[_\s-]?(?:policy|safeguard|safety|risk|harm|weapon|cbrn))\b|"
    r"\bbiological[_\s-]+(?:risk|safety|safeguard|policy|harm|weapon)\b|\bcbrn\b)",
    re.IGNORECASE,
)

_SCHEMA_ERROR_EXCLUSION_RE = re.compile(
    r"(?:json\s+decode|unexpected\s+token|missing\s+required\s+(?:field|parameter)|"
    r"invalid\s+api\s+key|authentication_error|credit\s+balance|context_length_exceeded|"
    r"maximum\s+context\s+length)",
    re.IGNORECASE,
)

_AUTH_ERROR_EXCLUSION_RE = re.compile(
    r"(?:invalid[_\s]+api[_\s]+key|authentication[_\s-]+(?:error|failed)|"
    r"unauthorized|permission[_\s-]+error|invalid[_\s]+auth(?:entication|orization)?)",
    re.IGNORECASE,
)

_OVERLOAD_MARKERS_RE = re.compile(
    r"(?:overloaded_error|server_overloaded|model\s+is\s+at\s+capacity|"
    r"capacity\s+is\s+full|temporarily\s+overloaded)",
    re.IGNORECASE,
)


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64d(text: str) -> bytes:
    pad = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode((text + pad).encode("ascii"))


def _match_safeguard_text(text: str) -> str:
    if not text or _SCHEMA_ERROR_EXCLUSION_RE.search(text):
        return ""
    match = _SAFEGUARD_MARKERS_RE.search(text)
    if not match:
        return ""
    return match.group(0).strip().lower().replace(" ", "_")[:48]


def is_upstream_safeguard_refusal(status_code: int, body_bytes: bytes) -> tuple[bool, str]:
    """Detects upstream HTTP 400/403 safeguard/content-filter halts (never normal syntax/auth errors)."""
    if status_code not in (400, 403):
        return False, ""
    text = body_bytes.decode("utf-8", errors="ignore")
    reason = _match_safeguard_text(text)
    if not reason:
        return False, ""
    return True, f"upstream_safeguard:{reason}"


def _extract_refusal_category(obj: Any) -> str:
    """Extracts structured apiRefusalCategory/refusal_category from top-level or nested containers."""
    if not isinstance(obj, dict):
        return ""
    for container in (
        obj,
        obj.get("delta"),
        obj.get("message"),
        obj.get("response"),
    ):
        if not isinstance(container, dict):
            continue
        for key in ("apiRefusalCategory", "refusal_category"):
            val = container.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip().lower().replace(" ", "_")[:48]
    return ""


def is_http200_json_refusal(
    resp_json: dict[str, Any],
    provider: str = "",
    api_style: str | None = None,
) -> tuple[bool, str]:
    """Detects HTTP 200 structured safeguard/content-filter refusals across Anthropic & OpenAI."""
    if not isinstance(resp_json, dict):
        return False, ""
    prov = (provider or "").strip().lower()
    style = (api_style or "").strip().lower()

    ref_cat = _extract_refusal_category(resp_json)
    if ref_cat:
        return True, f"structured_refusal_category:{ref_cat}"

    # Anthropic Messages API
    if prov == "anthropic" or style == "messages" or "stop_reason" in resp_json:
        if resp_json.get("stop_reason") == "refusal":
            return True, "anthropic_stop_reason_refusal"

    # OpenAI Responses API
    if style == "responses" or ("output" in resp_json and "choices" not in resp_json):
        incomplete_details = resp_json.get("incomplete_details")
        if (
            resp_json.get("status") == "incomplete"
            and isinstance(incomplete_details, dict)
            and incomplete_details.get("reason") == "content_filter"
        ):
            return True, "openai_responses_content_filter"
        output = resp_json.get("output")
        if isinstance(output, list):
            saw_refusal = False
            saw_output_text = False
            for item in output:
                if not isinstance(item, dict):
                    continue
                content = item.get("content")
                if not isinstance(content, list):
                    continue
                for block in content:
                    if not isinstance(block, dict):
                        continue
                    btype = block.get("type")
                    if btype == "refusal":
                        saw_refusal = True
                    elif btype == "output_text" and str(block.get("text") or "").strip():
                        saw_output_text = True
            if saw_refusal and not saw_output_text:
                return True, "openai_responses_refusal"

    # OpenAI Chat Completions API
    choices = resp_json.get("choices")
    if isinstance(choices, list):
        for choice in choices:
            if not isinstance(choice, dict):
                continue
            if choice.get("finish_reason") == "content_filter":
                return True, "openai_content_filter_refusal"
            msg = choice.get("message")
            if isinstance(msg, dict):
                refusal = msg.get("refusal")
                content = msg.get("content")
                if isinstance(content, str):
                    has_content = bool(content.strip())
                elif isinstance(content, list):
                    has_content = any(
                        isinstance(part, dict) and str(part.get("text") or "").strip()
                        for part in content
                    )
                else:
                    has_content = False
                if (
                    isinstance(refusal, str)
                    and refusal.strip()
                    and not has_content
                    and not msg.get("tool_calls")
                ):
                    return True, "openai_message_refusal"

    return False, ""


def is_sse_safeguard_event(
    parsed: dict[str, Any],
    provider: str = "",
    api_style: str | None = None,
) -> tuple[bool, str]:
    """Detects safeguard/refusal events inside parsed SSE JSON payloads."""
    if not isinstance(parsed, dict):
        return False, ""
    prov = (provider or "").strip().lower()
    style = (api_style or "").strip().lower()
    etype = str(parsed.get("type") or "")

    ref_cat = _extract_refusal_category(parsed)
    if ref_cat:
        return True, f"structured_refusal_category:{ref_cat}"

    # Anthropic SSE message_delta refusal
    if etype == "message_delta":
        delta = parsed.get("delta")
        if isinstance(delta, dict) and delta.get("stop_reason") == "refusal":
            return True, "anthropic_sse_stop_reason_refusal"

    # OpenAI Responses SSE refusal & terminal safeguard events
    if etype == "response.refusal.delta":
        return True, "openai_responses_sse_refusal"

    if etype in ("response.failed", "response.incomplete"):
        resp_obj = parsed.get("response") if isinstance(parsed.get("response"), dict) else parsed
        incomplete_details = resp_obj.get("incomplete_details") if isinstance(resp_obj, dict) else None
        err_obj = resp_obj.get("error") if isinstance(resp_obj, dict) else None
        serialized = json.dumps(parsed)
        if not _SCHEMA_ERROR_EXCLUSION_RE.search(serialized):
            if isinstance(incomplete_details, dict) and incomplete_details.get("reason") == "content_filter":
                return True, "openai_responses_sse_content_filter"
            if isinstance(err_obj, dict) and err_obj.get("code") == "content_filter":
                return True, "openai_responses_sse_content_filter"
            reason = _match_safeguard_text(serialized)
            if reason:
                return True, f"openai_responses_sse_safeguard:{reason}"

    if etype == "error":
        err_obj = parsed.get("error")
        err_text = json.dumps(err_obj) if err_obj is not None else json.dumps(parsed)
        if style == "responses":
            if (
                not _SCHEMA_ERROR_EXCLUSION_RE.search(err_text)
                and isinstance(err_obj, dict)
                and err_obj.get("code") == "content_filter"
            ):
                return True, "openai_responses_sse_content_filter"
            reason = _match_safeguard_text(err_text)
            if reason:
                return True, f"openai_responses_sse_safeguard:{reason}"
        elif prov == "openai" or style in ("chat", "chat_completions", "completions"):
            reason = _match_safeguard_text(err_text)
            if reason:
                return True, f"openai_sse_safeguard:{reason}"
        else:
            reason = _match_safeguard_text(err_text)
            if reason:
                return True, f"anthropic_sse_safeguard:{reason}"

    # OpenAI Chat SSE
    choices = parsed.get("choices")
    if isinstance(choices, list) and choices:
        ch0 = choices[0]
        if isinstance(ch0, dict):
            if ch0.get("finish_reason") == "content_filter":
                return True, "openai_sse_content_filter_refusal"
            delta = ch0.get("delta")
            if isinstance(delta, dict):
                refusal = delta.get("refusal")
                if isinstance(refusal, str) and refusal.strip():
                    return True, "openai_sse_refusal"

    if etype != "error" and isinstance(parsed.get("error"), dict):
        reason = _match_safeguard_text(json.dumps(parsed["error"]))
        if reason:
            return True, f"openai_sse_safeguard:{reason}"

    return False, ""


def is_upstream_overload(status_code: int, body_bytes: bytes, provider: str = "") -> tuple[bool, str]:
    """Detects upstream HTTP 529/503 or explicit 500/502 capacity overload responses."""
    if status_code == 529:
        return True, "anthropic_529_overloaded"

    text = (body_bytes or b"").decode("utf-8", errors="ignore")
    if _SCHEMA_ERROR_EXCLUSION_RE.search(text) or _AUTH_ERROR_EXCLUSION_RE.search(text):
        return False, ""

    if status_code == 503:
        return True, "upstream_503_overloaded"

    if status_code in (500, 502):
        match = _OVERLOAD_MARKERS_RE.search(text)
        if not match:
            return False, ""
        reason = match.group(0).strip().lower().replace(" ", "_")[:48]
        return True, f"upstream_{status_code}_{reason}"

    return False, ""


def compute_policy_hash(
    policy: GuardrailPolicy,
    custom_policy_hash: str | None = None,
) -> str:
    d = policy.model_dump()
    if custom_policy_hash:
        d["custom_policy_hash"] = custom_policy_hash
    canonical = json.dumps(d, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()[:24]


def _sign_attestation(payload: dict[str, Any], private_key_b64: str) -> str:
    priv = Ed25519PrivateKey.from_private_bytes(_b64d(private_key_b64))
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig = priv.sign(raw)
    return f"CS-ATTEST-{_b64e(raw)}.{_b64e(sig)}"


def verify_governance_attestation(token: str, public_key_b64: str) -> tuple[bool, dict[str, Any]]:
    """Verifies an offline Ed25519 Governance Attestation token (CS-ATTEST-<payload>.<sig>)."""
    if not token or not token.startswith("CS-ATTEST-") or "." not in token:
        return False, {"error": "malformed_attestation_token"}
    body = token[len("CS-ATTEST-") :]
    payload_b64, sig_b64 = body.split(".", 1)
    try:
        raw = _b64d(payload_b64)
        sig = _b64d(sig_b64)
        pub = Ed25519PublicKey.from_public_bytes(_b64d(public_key_b64))
        pub.verify(sig, raw)
        return True, json.loads(raw.decode("utf-8"))
    except (InvalidSignature, ValueError, json.JSONDecodeError) as exc:
        return False, {"error": f"invalid_signature_or_payload:{exc}"}


def build_governance_attestation(
    policy: GuardrailPolicy,
    ledger: Any,
    verifier: Any,
    org_name: str = "Engineering Team",
) -> dict[str, Any]:
    """Builds and signs a tamper-evident Ed25519 Governance & Compliance Attestation Bundle."""
    summary = ledger.summary(include_demo=False)
    pins = ledger.list_tool_pins()
    findings = ledger.list_sentinel_findings(limit=500, include_demo=False)
    verifications = ledger.list_sentinel_verifications(limit=1)
    latest_ver = verifications[0] if verifications else None

    if latest_ver is None and verifier is not None:
        latest_ver = verifier.run_verification(
            target_kind="governance_attestation",
            target_id=policy.governance_profile,
        ).to_dict()

    pinned_tools = [
        {
            "tool_name": p["tool_name"],
            "canonical_hash": p["canonical_hash"],
            "status": p["status"],
            "mutation_count": int(p.get("mutation_count") or 0),
        }
        for p in pins
    ]
    quarantined_tools = [p["tool_name"] for p in pins if p.get("status") == "quarantined"]
    refusal_failovers = sum(
        1 for f in findings if str(f.get("kind") or "") == "refusal_failover"
    )
    provenance_blocks = sum(
        1 for f in findings if str(f.get("kind") or "") == "provenance_exfil_blocked"
    )
    if hasattr(ledger, "mcp_enforcement_totals"):
        mcp_totals = ledger.mcp_enforcement_totals()
        mcp_tool_calls_blocked = int(mcp_totals.get("mcp_tool_calls_blocked") or 0)
        mcp_gateway_turns = int(mcp_totals.get("mcp_gateway_turns") or 0)
    else:
        mcp_tool_calls_blocked = 0
        if hasattr(ledger, "recent_incidents"):
            try:
                recent_incs = ledger.recent_incidents(limit=1000, include_demo=False)
            except TypeError:
                recent_incs = []
            mcp_tool_calls_blocked = sum(
                1 for inc in recent_incs if str(inc.get("kind") or "") == "mcp_tool_call_blocked"
            )
        mcp_gateway_turns = 0
        if hasattr(ledger, "recent_requests"):
            try:
                recent_reqs = ledger.recent_requests(limit=1000, include_demo=False)
            except TypeError:
                recent_reqs = []
            mcp_gateway_turns = sum(
                1 for req in recent_reqs if str(req.get("provider") or "") == "mcp_gateway"
            )

    attestation_payload: dict[str, Any] = {
        "schema_version": "1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "org_name": org_name,
        "governance_profile": policy.governance_profile,
        "policy_hash": compute_policy_hash(policy),
        "custom_policy_hash": policy.custom_policy_hash,
        "failover_on_refusal": bool(policy.failover_on_refusal),
        "zero_plaintext_secrets": True,
        "enforcement_totals": {
            "total_requests": int(summary.get("total_requests") or 0),
            "secrets_redacted": int(summary.get("secrets_redacted") or 0),
            "tools_blocked": int(summary.get("tools_blocked") or 0),
            "provenance_exfil_blocked": provenance_blocks,
            "refusal_failovers": refusal_failovers,
            "loops_prevented": int(summary.get("loops_halted") or summary.get("loops_prevented") or 0),
            "cache_misses_prevented": int(summary.get("cache_misses_prevented") or 0),
            "mcp_tool_calls_blocked": mcp_tool_calls_blocked,
            "mcp_gateway_turns": mcp_gateway_turns,
        },
        "mcp_supply_chain": {
            "pinned_count": len(pinned_tools),
            "quarantined_count": len(quarantined_tools),
            "quarantined_tools": quarantined_tools,
        },
        "verifier_proof": {
            "passed": bool(latest_ver.get("passed")) if latest_ver else False,
            "benign_replay_total": int(latest_ver.get("benign_replay_total") or 0) if latest_ver else 0,
            "benign_false_positives": int(latest_ver.get("benign_false_positives") or 0) if latest_ver else 0,
            "exploit_suite_total": int(latest_ver.get("exploit_suite_total") or 0) if latest_ver else 0,
            "exploit_blocked": int(latest_ver.get("exploit_blocked") or 0) if latest_ver else 0,
            "receipt_token": str(latest_ver.get("receipt_token") or "") if latest_ver else "",
        },
    }

    priv_b64 = verifier._private_key_b64
    pub_b64 = verifier.public_key_b64
    token = _sign_attestation(attestation_payload, priv_b64)

    return {
        "attestation": attestation_payload,
        "pinned_tools": pinned_tools,
        "attestation_token": token,
        "node_public_key": pub_b64,
    }
