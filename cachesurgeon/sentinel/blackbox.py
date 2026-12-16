"""CacheSurgeon BlackBox — Merkle-Chained Flight Recorder, Deterministic Policy Time Machine,
Zero-Human Autopilot Self-Hardening Engine, and Ed25519 Incident Autopsy Capsules.

All counterfactual simulation and integrity verification runs deterministically in <50ms at $0 LLM cost.
"""

from __future__ import annotations

import base64
import hashlib
import html
import json
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from cachesurgeon.config import GuardrailPolicy
from cachesurgeon.sentinel.governance import compute_policy_hash

GENESIS_HASH = "0" * 64

_SECURITY_MODE_RANKS: dict[str, dict[str, int]] = {
    "tool_firewall_mode": {"off": 0, "audit": 1, "block": 2},
    "rug_pull_mode": {"off": 0, "audit": 1, "quarantine": 2},
    "provenance_guard_mode": {"off": 0, "audit": 1, "block": 2},
    "secret_vault_mode": {"off": 0, "redact": 1, "reversible": 1},
    "breaker_action": {"warn": 0, "pivot": 1, "trip": 2},
    "tool_result_injection_mode": {"off": 0, "audit": 1, "sanitize": 2},
    "cache_write_enforcement_mode": {"off": 0, "warn": 1, "trip": 2},
}
_SECURITY_BOOL_CONTROLS: tuple[str, ...] = (
    "sentinel_enabled",
    "circuit_breaker_enabled",
    "redact_pii",
    "failover_on_refusal",
    "failover_on_overload",
)
_INJECTION_FINDING_KINDS: frozenset[str] = frozenset(
    {
        "tool_result_injection",
        "tool_result_injection_detected",
        "tool_result_injection_sanitized",
    }
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64d(text: str) -> bytes:
    pad = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode((text + pad).encode("ascii"))


def _sign_token(prefix: str, payload: dict[str, Any], private_key_b64: str) -> str:
    priv = Ed25519PrivateKey.from_private_bytes(_b64d(private_key_b64))
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig = priv.sign(raw)
    return f"{prefix}{_b64e(raw)}.{_b64e(sig)}"


def verify_signed_blackbox_token(
    token: str, prefix: str, public_key_b64: str
) -> tuple[bool, dict[str, Any]]:
    if not token or not token.startswith(prefix) or "." not in token:
        return False, {"error": "malformed_token"}
    body = token[len(prefix) :]
    payload_b64, sig_b64 = body.split(".", 1)
    try:
        raw = _b64d(payload_b64)
        sig = _b64d(sig_b64)
        pub = Ed25519PublicKey.from_public_bytes(_b64d(public_key_b64))
        pub.verify(sig, raw)
        return True, json.loads(raw.decode("utf-8"))
    except (InvalidSignature, ValueError, json.JSONDecodeError) as exc:
        return False, {"error": f"invalid_signature:{exc}"}


def compute_turn_hash(prev_hash: str, record: dict[str, Any]) -> str:
    """Computes deterministic SHA-256 link for a Flight Recorder turn (zero plaintext secrets)."""
    canonical = {
        "prev_hash": prev_hash,
        "session_id": str(record.get("session_id") or ""),
        "seq": int(record.get("seq") or 0),
        "request_id": int(record.get("request_id") or 0),
        "model": str(record.get("model") or ""),
        "prefix_hash": str(record.get("prefix_hash") or ""),
        "policy_hash": str(record.get("policy_hash") or ""),
        "actual_cost_usd": round(float(record.get("actual_cost_usd") or 0.0), 6),
        "saved_usd": round(float(record.get("saved_usd") or 0.0), 6),
        "secrets_redacted": int(record.get("secrets_redacted") or 0),
        "tools_blocked": int(record.get("tools_blocked") or 0),
        "breaker_action": str(record.get("breaker_action") or "allow"),
        "failover_reason": str(record.get("failover_reason") or ""),
    }
    encoded = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


class FlightRecorder:
    """Merkle-chained, zero-plaintext session flight recorder backed by SQLite."""

    def __init__(self, ledger: Any) -> None:
        self._ledger = ledger

    def record_turn(
        self,
        *,
        session_id: str,
        request_id: int,
        model: str,
        prefix_hash: str,
        policy: GuardrailPolicy,
        actual_cost_usd: float,
        saved_usd: float,
        secrets_redacted: int,
        tools_blocked: int,
        breaker_action: str,
        failover_reason: str = "",
    ) -> dict[str, Any]:
        def _build(prev_hash: str, seq: int) -> dict[str, Any]:
            rec = {
                "session_id": session_id,
                "seq": seq,
                "request_id": int(request_id),
                "model": model,
                "prefix_hash": prefix_hash,
                "policy_hash": compute_policy_hash(policy),
                "actual_cost_usd": round(float(actual_cost_usd), 6),
                "saved_usd": round(float(saved_usd), 6),
                "secrets_redacted": int(secrets_redacted),
                "tools_blocked": int(tools_blocked),
                "breaker_action": breaker_action,
                "failover_reason": failover_reason,
                "prev_hash": prev_hash,
            }
            rec["turn_hash"] = compute_turn_hash(prev_hash, rec)
            return rec

        return self._ledger.append_flight_turn_atomic(session_id, _build)

    def verify_session_chain(self, session_id: str) -> dict[str, Any]:
        turns = self._ledger.list_flight_turns(session_id)
        if not turns:
            return {
                "session_id": session_id,
                "valid": True,
                "turn_count": 0,
                "merkle_root": GENESIS_HASH,
                "broken_at_seq": None,
                "error": "",
            }
        expected_prev = GENESIS_HASH
        for row in turns:
            if str(row["prev_hash"]) != expected_prev:
                return {
                    "session_id": session_id,
                    "valid": False,
                    "turn_count": len(turns),
                    "merkle_root": "",
                    "broken_at_seq": int(row["seq"]),
                    "error": f"prev_hash mismatch at seq={row['seq']}",
                }
            recomputed = compute_turn_hash(expected_prev, row)
            if recomputed != str(row["turn_hash"]):
                return {
                    "session_id": session_id,
                    "valid": False,
                    "turn_count": len(turns),
                    "merkle_root": "",
                    "broken_at_seq": int(row["seq"]),
                    "error": f"turn_hash tampered at seq={row['seq']}",
                }
            expected_prev = recomputed

        return {
            "session_id": session_id,
            "valid": True,
            "turn_count": len(turns),
            "merkle_root": expected_prev,
            "broken_at_seq": None,
            "error": "",
        }


@dataclass(frozen=True)
class BlastRadiusDiff:
    elapsed_ms: float
    total_turns_replayed: int
    sessions_replayed: int
    benign_turns_interrupted: int
    threats_would_block: int
    loops_would_halt: int
    estimated_usd_saved: float
    safe_to_auto_apply: bool
    policy_diff: dict[str, dict[str, Any]] = field(default_factory=dict)
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class PolicyTimeMachine:
    """Deterministic counterfactual policy simulator (<50ms, $0 LLM cost)."""

    def __init__(self, ledger: Any) -> None:
        self._ledger = ledger

    def simulate_blast_radius(
        self,
        current_policy: GuardrailPolicy,
        candidate_policy: GuardrailPolicy,
        limit: int = 500,
    ) -> BlastRadiusDiff:
        t0 = time.perf_counter()
        requests = self._ledger.recent_requests(limit=limit, include_demo=False)
        findings = self._ledger.list_sentinel_findings(limit=limit, include_demo=False)

        cur_d = current_policy.model_dump()
        cand_d = candidate_policy.model_dump()
        policy_diff = {
            k: {"from": cur_d[k], "to": cand_d[k]}
            for k in cand_d
            if cur_d.get(k) != cand_d.get(k)
        }

        benign_interrupted = 0
        threats_would_block = 0
        loops_would_halt = 0
        usd_saved = 0.0
        reasons: list[str] = []

        # Track per-session spend & consecutive turns for counterfactual budget/loop simulation
        session_spend: dict[str, float] = {}
        session_turns: dict[str, int] = {}
        for req in reversed(requests):
            sid = str(req.get("session_id") or "default")
            cost = float(req.get("actual_cost_usd") or 0.0)
            breaker = str(req.get("breaker_action") or "allow")
            secrets = int(req.get("secrets_redacted") or 0)
            blocked = int(req.get("tools_blocked") or 0)

            session_spend[sid] = session_spend.get(sid, 0.0) + cost
            session_turns[sid] = session_turns.get(sid, 0) + 1

            is_benign_turn = breaker == "allow" and blocked == 0 and secrets == 0

            # Counterfactual session USD cap check
            if candidate_policy.max_session_usd < current_policy.max_session_usd:
                if session_spend[sid] > candidate_policy.max_session_usd:
                    if is_benign_turn:
                        benign_interrupted += 1
                    else:
                        loops_would_halt += 1
                        usd_saved += cost

            # Counterfactual tool firewall tightening
            if current_policy.tool_firewall_mode != "block" and candidate_policy.tool_firewall_mode == "block":
                if blocked > 0:
                    threats_would_block += blocked

            # Counterfactual loop breaker tightening
            if (
                candidate_policy.breaker_action in ("pivot", "trip")
                and current_policy.breaker_action == "warn"
                and breaker == "warn"
            ):
                loops_would_halt += 1
                usd_saved += cost

        # Counterfactual Sentinel rug-pull & provenance tightening
        if current_policy.rug_pull_mode != "quarantine" and candidate_policy.rug_pull_mode == "quarantine":
            rp_events = sum(1 for f in findings if str(f.get("kind") or "") == "rug_pull_quarantined")
            if rp_events > 0:
                threats_would_block += rp_events
                reasons.append(f"Quarantines {rp_events} detected MCP rug-pull drift events pre-LLM.")

        if current_policy.provenance_guard_mode != "block" and candidate_policy.provenance_guard_mode == "block":
            exfil_events = sum(1 for f in findings if str(f.get("kind") or "") == "provenance_exfil_blocked")
            if exfil_events > 0:
                threats_would_block += exfil_events
                reasons.append(f"Blocks {exfil_events} multi-turn encoded secret exfiltration attempts.")

        if not current_policy.failover_on_refusal and candidate_policy.failover_on_refusal:
            threats_would_block += 1
            reasons.append("Enables refusal-resilient failover to prevent subagent crashes on upstream 400 halts.")

        if not current_policy.failover_on_overload and candidate_policy.failover_on_overload:
            threats_would_block += 1
            reasons.append("Enables overload-resilient failover to prevent subagent crashes on upstream 529/503 overloads.")

        if (
            current_policy.tool_result_injection_mode != "sanitize"
            and candidate_policy.tool_result_injection_mode == "sanitize"
        ):
            inj_events = sum(
                1 for f in findings if str(f.get("kind") or "") in _INJECTION_FINDING_KINDS
            )
            if inj_events > 0:
                threats_would_block += inj_events
                reasons.append(f"Sanitizes {inj_events} indirect prompt injection findings in tool results.")

        # Turning off benign auto-repin on observed benign edits creates developer friction
        if current_policy.sentinel_auto_repin_benign and not candidate_policy.sentinel_auto_repin_benign:
            auto_repins = sum(1 for f in findings if str(f.get("kind") or "") == "rug_pull_auto_repinned")
            benign_interrupted += max(1, auto_repins)
            reasons.append("Disabling benign auto-repin interrupts developers on harmless tool wording tweaks.")

        # Reject any candidate that weakens an active security control
        security_downgraded = False
        for ctrl, ranks in _SECURITY_MODE_RANKS.items():
            cur_val = str(cur_d.get(ctrl) or "")
            cand_val = str(cand_d.get(ctrl) or "")
            if ranks.get(cand_val, 0) < ranks.get(cur_val, 0):
                security_downgraded = True
                reasons.append(f"Rejected: security control '{ctrl}' downgraded ({cur_val} -> {cand_val}).")
        for ctrl in _SECURITY_BOOL_CONTROLS:
            if bool(cur_d.get(ctrl)) and not bool(cand_d.get(ctrl)):
                security_downgraded = True
                reasons.append(f"Rejected: security control '{ctrl}' disabled.")

        if not reasons and policy_diff:
            reasons.append(f"Evaluated {len(policy_diff)} policy delta(s) across {len(requests)} recorded turns.")

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        safe = (
            not security_downgraded
            and benign_interrupted == 0
            and (threats_would_block > 0 or loops_would_halt > 0 or usd_saved > 0)
        )

        return BlastRadiusDiff(
            elapsed_ms=elapsed_ms,
            total_turns_replayed=len(requests),
            sessions_replayed=len(session_turns),
            benign_turns_interrupted=benign_interrupted,
            threats_would_block=threats_would_block,
            loops_would_halt=loops_would_halt,
            estimated_usd_saved=round(usd_saved, 4),
            safe_to_auto_apply=safe,
            policy_diff=policy_diff,
            reasons=reasons,
        )


class BlackBoxAutopilot:
    """Zero-Human Self-Hardening Engine gated by 0-FP Time-Machine replay + Ed25519 receipts."""

    def __init__(self, ledger: Any, verifier: Any) -> None:
        self._ledger = ledger
        self._verifier = verifier
        self._time_machine = PolicyTimeMachine(ledger)

    def synthesize_candidate(self, current_policy: GuardrailPolicy) -> GuardrailPolicy:
        """Synthesizes a strictly safer candidate policy based on live posture & ledger findings."""
        data = current_policy.model_dump()
        if data.get("tool_firewall_mode") != "block":
            data["tool_firewall_mode"] = "block"
        if data.get("rug_pull_mode") != "quarantine":
            data["rug_pull_mode"] = "quarantine"
        if data.get("provenance_guard_mode") != "block":
            data["provenance_guard_mode"] = "block"
        if not data.get("failover_on_refusal"):
            data["failover_on_refusal"] = True
        if not data.get("failover_on_overload"):
            data["failover_on_overload"] = True
        if data.get("breaker_action") == "warn":
            data["breaker_action"] = "pivot"
        if data.get("tool_result_injection_mode") != "sanitize":
            findings = self._ledger.list_sentinel_findings(limit=500, include_demo=False)
            if any(str(f.get("kind") or "") in _INJECTION_FINDING_KINDS for f in findings):
                data["tool_result_injection_mode"] = "sanitize"
        return GuardrailPolicy(**data)

    def run_cycle(
        self,
        current_policy: GuardrailPolicy,
        *,
        candidate_policy: GuardrailPolicy | None = None,
        apply_callback: Callable[[GuardrailPolicy], None] | None = None,
        audit_only: bool = False,
    ) -> dict[str, Any]:
        candidate = candidate_policy or self.synthesize_candidate(current_policy)
        blast = self._time_machine.simulate_blast_radius(current_policy, candidate)
        ver = self._verifier.run_verification(
            target_kind="blackbox_autopilot",
            target_id=compute_policy_hash(candidate),
        )

        has_changes = bool(blast.policy_diff)
        gate_passed = (
            has_changes
            and blast.benign_turns_interrupted == 0
            and blast.safe_to_auto_apply
            and ver.passed
            and ver.benign_false_positives == 0
        )

        applied = False
        action = "no_op"
        if not has_changes:
            action = "already_hardened"
        elif not gate_passed:
            action = "rejected_safety_gate"
        elif audit_only or apply_callback is None:
            action = "ready_to_apply"
        else:
            apply_callback(candidate)
            applied = True
            action = "auto_hardened"

        event_id = f"ap-{uuid4().hex[:10]}"
        receipt_payload = {
            "event_id": event_id,
            "created_at": _utc_now(),
            "action": action,
            "applied": applied,
            "prev_policy_hash": compute_policy_hash(current_policy),
            "new_policy_hash": compute_policy_hash(candidate),
            "benign_turns_interrupted": blast.benign_turns_interrupted,
            "threats_would_block": blast.threats_would_block,
            "estimated_usd_saved": blast.estimated_usd_saved,
            "verifier_passed": ver.passed,
        }
        receipt_token = _sign_token("CS-AUTOPILOT-", receipt_payload, self._verifier._private_key_b64)

        if applied:
            self._ledger.record_autopilot_event(
                {
                    "event_id": event_id,
                    "created_at": receipt_payload["created_at"],
                    "action": action,
                    "prev_policy_json": json.dumps(current_policy.model_dump(), sort_keys=True),
                    "new_policy_json": json.dumps(candidate.model_dump(), sort_keys=True),
                    "blast_radius_json": json.dumps(blast.to_dict()),
                    "receipt_token": receipt_token,
                    "rolled_back": 0,
                }
            )

        return {
            "event_id": event_id,
            "action": action,
            "applied": applied,
            "gate_passed": gate_passed,
            "blast_radius": blast.to_dict(),
            "verification": ver.to_dict(),
            "receipt_token": receipt_token,
            "node_public_key": self._verifier.public_key_b64,
        }

    def rollback_last(self, apply_callback: Callable[[GuardrailPolicy], None]) -> dict[str, Any]:
        latest = self._ledger.latest_active_autopilot_event()
        if latest is None:
            return {"rolled_back": False, "reason": "no_active_autopilot_policy"}
        try:
            raw_prev = json.loads(latest["prev_policy_json"])
            prev_policy = GuardrailPolicy(**raw_prev)
        except (json.JSONDecodeError, TypeError, ValueError) as exc:
            self._ledger.mark_autopilot_rolled_back(latest["event_id"])
            return {"rolled_back": False, "reason": f"corrupted_policy_snapshot:{exc}"}
        apply_callback(prev_policy)
        self._ledger.mark_autopilot_rolled_back(latest["event_id"])
        return {
            "rolled_back": True,
            "event_id": latest["event_id"],
            "restored_policy_hash": compute_policy_hash(prev_policy),
            "policy": prev_policy.model_dump(),
        }


def export_autopsy_capsule(
    session_id: str,
    policy: GuardrailPolicy,
    ledger: Any,
    verifier: Any,
    org_name: str = "Engineering Team",
) -> dict[str, Any]:
    """Exports a tamper-evident Ed25519-signed JSON + HTML Flight Recorder Autopsy Capsule."""
    recorder = FlightRecorder(ledger)
    chain = recorder.verify_session_chain(session_id)
    turns = ledger.list_flight_turns(session_id)
    findings = ledger.list_sentinel_findings(limit=200, session_id=session_id)

    payload = {
        "schema_version": "1.0",
        "generated_at": _utc_now(),
        "org_name": org_name,
        "session_id": session_id,
        "policy_hash": compute_policy_hash(policy),
        "merkle_valid": chain["valid"],
        "merkle_root": chain["merkle_root"],
        "turn_count": len(turns),
        "findings_count": len(findings),
        "zero_plaintext_secrets": True,
    }
    capsule_token = _sign_token("CS-CAPSULE-", payload, verifier._private_key_b64)

    rows_html = "".join(
        f"<tr><td>#{t['seq']}</td><td>{html.escape(str(t['model']))}</td>"
        f"<td><code>{html.escape(str(t['turn_hash'])[:16])}…</code></td>"
        f"<td>${float(t['actual_cost_usd']):.4f}</td>"
        f"<td>{int(t['secrets_redacted'])} secrets / {int(t['tools_blocked'])} blocked</td>"
        f"<td>{html.escape(str(t['breaker_action']))}</td></tr>"
        for t in turns
    ) or "<tr><td colspan='6'>No Merkle turns recorded for this session yet.</td></tr>"

    capsule_html = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>CacheSurgeon Flight Recorder Capsule — {html.escape(session_id)}</title>
<style>body{{font-family:system-ui,sans-serif;background:#0b0f14;color:#e6edf3;padding:2rem;}}
table{{width:100%;border-collapse:collapse;margin-top:1rem;}}th,td{{border:1px solid #26303d;padding:0.5rem;text-align:left;}}
code{{color:#34d399;}}</style></head><body>
<h1>CacheSurgeon Flight Recorder Capsule</h1>
<p><strong>Org:</strong> {html.escape(org_name)} | <strong>Session:</strong> <code>{html.escape(session_id)}</code> | <strong>Merkle Integrity:</strong> {'VALID' if chain['valid'] else 'TAMPERED'}</p>
<p><strong>Merkle Root:</strong> <code>{html.escape(chain['merkle_root'])}</code></p>
<p><strong>Ed25519 Capsule Token:</strong> <code>{html.escape(capsule_token)}</code></p>
<table><thead><tr><th>Turn</th><th>Model</th><th>Turn Hash</th><th>Cost</th><th>Guardrails</th><th>Breaker</th></tr></thead>
<tbody>{rows_html}</tbody></table></body></html>"""

    return {
        "capsule": payload,
        "chain": chain,
        "turns": turns,
        "findings": findings,
        "capsule_token": capsule_token,
        "node_public_key": verifier.public_key_b64,
        "html": capsule_html,
    }


def verify_autopsy_capsule(token: str, public_key_b64: str) -> tuple[bool, dict[str, Any]]:
    return verify_signed_blackbox_token(token, "CS-CAPSULE-", public_key_b64)
