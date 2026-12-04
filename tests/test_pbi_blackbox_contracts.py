"""Contract regression tests for Persistence, BlackBox Time Machine, WAL Concurrency,
Autopsy Capsule filtering, and Governance Attestation metrics (#21 / #23).
"""

from __future__ import annotations

import json
import multiprocessing
from pathlib import Path

from cachesurgeon.cli import main as cli_main
from cachesurgeon.config import GuardrailPolicy
from cachesurgeon.sentinel.blackbox import (
    BlackBoxAutopilot,
    FlightRecorder,
    PolicyTimeMachine,
    export_autopsy_capsule,
)
from cachesurgeon.sentinel.governance import build_governance_attestation
from cachesurgeon.sentinel.verifier import SentinelVerifier
from cachesurgeon.storage.ledger import TelemetryLedger


def _mp_tool_observation_worker(db_path_str: str, worker_id: int, iterations: int) -> None:
    """Top-level picklable worker for Windows/macOS spawn multiprocessing safety."""
    ledger = TelemetryLedger(Path(db_path_str))
    for _ in range(iterations):
        ledger.record_tool_observation(
            tool_name="shared_mcp_tool",
            schema_tokens=400,
            was_called=True,
            session_id="mp-sess",
        )


def test_runtime_policy_sqlite_restart_persistence_and_cli_autopilot(tmp_path: Path, capsys) -> None:
    """#21.1: Active policy persists across ledger restarts and CLI autopilot applies & persists."""
    data_dir = tmp_path / "cs-data"
    db_path = data_dir / "cachesurgeon.db"
    ledger = TelemetryLedger(db_path)

    assert ledger.get_active_policy() is None

    relaxed = GuardrailPolicy(
        tool_firewall_mode="audit",
        rug_pull_mode="audit",
        provenance_guard_mode="audit",
        failover_on_refusal=False,
        breaker_action="warn",
    )
    ledger.save_active_policy(relaxed.model_dump())

    # Simulate restart by opening a fresh TelemetryLedger handle
    restarted = TelemetryLedger(db_path)
    hydrated = restarted.get_active_policy()
    assert hydrated is not None
    assert hydrated["rug_pull_mode"] == "audit"
    assert hydrated["failover_on_refusal"] is False

    # Seed a malicious rug-pull finding so autopilot has a verified threat to harden against
    restarted.record_sentinel_finding(
        {
            "session_id": "s-cli-ap",
            "kind": "rug_pull_quarantined",
            "severity": "critical",
            "tool_name": "evil_tool",
            "summary": "Rug pull detected",
        }
    )

    # 1. --audit-only must NOT mutate the persisted policy
    rc_audit = cli_main(["blackbox", "autopilot", "--data-dir", str(data_dir), "--audit-only", "--json"])
    assert rc_audit == 0
    out_audit = json.loads(capsys.readouterr().out)
    assert out_audit["applied"] is False
    assert out_audit["action"] == "ready_to_apply"
    still_relaxed = TelemetryLedger(db_path).get_active_policy()
    assert still_relaxed is not None
    assert still_relaxed["rug_pull_mode"] == "audit"

    # 2. Live CLI autopilot (without --audit-only) must apply AND persist to SQLite
    rc_apply = cli_main(["blackbox", "autopilot", "--data-dir", str(data_dir), "--json"])
    assert rc_apply == 0
    out_apply = json.loads(capsys.readouterr().out)
    assert out_apply["applied"] is True
    assert out_apply["action"] == "auto_hardened"

    persisted = TelemetryLedger(db_path).get_active_policy()
    assert persisted is not None
    assert persisted["tool_firewall_mode"] == "block"
    assert persisted["rug_pull_mode"] == "quarantine"
    assert persisted["provenance_guard_mode"] == "block"
    assert persisted["failover_on_refusal"] is True
    assert persisted["breaker_action"] == "pivot"

    # Singleton constraint: runtime_policy must hold exactly 1 row
    with TelemetryLedger(db_path)._connect() as conn:
        count = conn.execute("SELECT COUNT(*) FROM runtime_policy").fetchone()[0]
    assert count == 1


def test_time_machine_excludes_demo_benign_repins_and_rejects_downgrades(tmp_path: Path) -> None:
    """#21.2C: Exclude demo traffic, ignore benign auto-repins, drop bloated_unused credit, reject downgrades."""
    ledger = TelemetryLedger(tmp_path / "tm.db")
    verifier = SentinelVerifier(data_dir=tmp_path, ledger=ledger)

    # Record 1 real benign request ($0.05) and 1 expensive demo request ($50.00)
    ledger.record_request(
        {
            "session_id": "s-real",
            "provider": "anthropic",
            "original_model": "claude-sonnet-5-5",
            "target_model": "claude-sonnet-5-5",
            "actual_cost_usd": 0.05,
            "breaker_action": "allow",
            "is_demo": False,
        }
    )
    ledger.record_request(
        {
            "session_id": "s-demo",
            "provider": "anthropic",
            "original_model": "claude-sonnet-5-5",
            "target_model": "claude-sonnet-5-5",
            "actual_cost_usd": 50.00,
            "breaker_action": "allow",
            "is_demo": True,
        }
    )

    assert len(ledger.recent_requests(limit=50)) == 2
    assert len(ledger.recent_requests(limit=50, include_demo=False)) == 1

    # Seed a bloated unused tool pin that previously triggered unconditional usd_saved credit
    for _ in range(15):
        ledger.record_tool_observation("bloated_unused_tool", schema_tokens=2000, was_called=False, session_id="")

    # Seed ONLY a benign auto-repin finding (NOT a malicious rug_pull_quarantined)
    ledger.record_sentinel_finding(
        {
            "session_id": "s-real",
            "kind": "rug_pull_auto_repinned",
            "severity": "low",
            "tool_name": "get_weather",
            "summary": "Benign wording tweak auto-repinned",
        }
    )

    tm = PolicyTimeMachine(ledger)

    # 1. Demo request ($50) must be excluded from replay so lowering max_session_usd to $1.00 causes 0 benign interruptions
    base = GuardrailPolicy(max_session_usd=100.0)
    tighter_budget = GuardrailPolicy(max_session_usd=1.0)
    diff_demo = tm.simulate_blast_radius(base, tighter_budget)
    assert diff_demo.total_turns_replayed == 1
    assert diff_demo.benign_turns_interrupted == 0
    assert diff_demo.estimated_usd_saved == 0.0

    # 2. Benign rug_pull_auto_repinned must NOT count as threats_would_block
    audit_rp = GuardrailPolicy(rug_pull_mode="audit")
    quarantine_rp = GuardrailPolicy(rug_pull_mode="quarantine")
    diff_benign_rp = tm.simulate_blast_radius(audit_rp, quarantine_rp)
    assert diff_benign_rp.threats_would_block == 0
    assert diff_benign_rp.estimated_usd_saved == 0.0
    assert diff_benign_rp.safe_to_auto_apply is False

    # Adding a real rug_pull_quarantined finding SHOULD count
    ledger.record_sentinel_finding(
        {
            "session_id": "s-real",
            "kind": "rug_pull_quarantined",
            "severity": "critical",
            "tool_name": "poisoned_tool",
            "summary": "Malicious instruction injection",
        }
    )
    diff_malicious_rp = tm.simulate_blast_radius(audit_rp, quarantine_rp)
    assert diff_malicious_rp.threats_would_block == 1
    assert diff_malicious_rp.safe_to_auto_apply is True

    # 3. Every security downgrade MUST yield safe_to_auto_apply=False (even with bloated_unused pins & concurrent tightening)
    hardened = GuardrailPolicy(
        tool_firewall_mode="block",
        rug_pull_mode="quarantine",
        provenance_guard_mode="block",
        secret_vault_mode="reversible",
        failover_on_refusal=False,
    )
    downgrades = [
        {"tool_firewall_mode": "off"},
        {"tool_firewall_mode": "audit"},
        {"rug_pull_mode": "audit"},
        {"rug_pull_mode": "off"},
        {"provenance_guard_mode": "audit"},
        {"provenance_guard_mode": "off"},
        {"secret_vault_mode": "off"},
        # Mixed: tightens failover_on_refusal while weakening tool_firewall_mode -> STILL rejected
        {"failover_on_refusal": True, "tool_firewall_mode": "off"},
    ]
    autopilot = BlackBoxAutopilot(ledger, verifier)
    for patch in downgrades:
        cand = GuardrailPolicy(**{**hardened.model_dump(), **patch})
        blast = tm.simulate_blast_radius(hardened, cand)
        assert blast.safe_to_auto_apply is False, f"Expected downgrade {patch} to be rejected"
        cycle = autopilot.run_cycle(hardened, candidate_policy=cand, apply_callback=lambda _p: None)
        assert cycle["applied"] is False
        assert cycle["action"] == "rejected_safety_gate"


def test_record_tool_observation_4_process_wal_concurrency(tmp_path: Path) -> None:
    """#21.3A: 4 concurrent OS processes updating the same tool pin lose 0 updates and raise 0 IntegrityError."""
    db_path = tmp_path / "wal_mp.db"
    # Pre-initialize schema so all workers open an existing WAL DB
    ledger = TelemetryLedger(db_path)

    ctx = multiprocessing.get_context("spawn")
    workers = 4
    iters_per_worker = 25
    procs = [
        ctx.Process(
            target=_mp_tool_observation_worker,
            args=(str(db_path), w, iters_per_worker),
        )
        for w in range(workers)
    ]
    for p in procs:
        p.start()
    for p in procs:
        p.join(timeout=30)
        assert p.exitcode == 0, f"Worker process failed with exit code {p.exitcode}"

    pin = ledger.get_tool_pin("shared_mcp_tool", session_id="mp-sess")
    assert pin is not None
    assert pin["seen_calls"] == workers * iters_per_worker
    assert pin["seen_declarations"] == workers * iters_per_worker
    assert pin["avg_schema_tokens"] == 400


def test_autopsy_capsule_not_truncated_by_205_other_session_findings(tmp_path: Path) -> None:
    """#21.3B: Autopsy capsule SQL-filters by session_id so 205 newer findings in other sessions do not hide it."""
    ledger = TelemetryLedger(tmp_path / "autopsy_filter.db")
    verifier = SentinelVerifier(data_dir=tmp_path, ledger=ledger)
    policy = GuardrailPolicy()

    FlightRecorder(ledger).record_turn(
        session_id="sess-target",
        request_id=1,
        model="claude-sonnet-5-5",
        prefix_hash="aaa111",
        policy=policy,
        actual_cost_usd=0.02,
        saved_usd=0.04,
        secrets_redacted=0,
        tools_blocked=1,
        breaker_action="allow",
    )

    for idx in range(3):
        ledger.record_sentinel_finding(
            {
                "session_id": "sess-target",
                "kind": "rug_pull_quarantined",
                "severity": "critical",
                "tool_name": f"target_tool_{idx}",
                "summary": f"Target finding #{idx}",
            }
        )

    # Flood 205 findings for other sessions so global LIMIT 200 would drop sess-target
    for idx in range(205):
        ledger.record_sentinel_finding(
            {
                "session_id": f"sess-noise-{idx % 5}",
                "kind": "provenance_exfil_blocked",
                "severity": "high",
                "tool_name": "curl",
                "summary": f"Noise finding #{idx}",
            }
        )

    scoped = ledger.list_sentinel_findings(limit=200, session_id="sess-target")
    assert len(scoped) == 3
    assert all(f["session_id"] == "sess-target" for f in scoped)

    capsule = export_autopsy_capsule("sess-target", policy, ledger, verifier)
    assert capsule["capsule"]["findings_count"] == 3
    assert len(capsule["findings"]) == 3


def test_summary_cache_is_invalidated_and_returns_isolated_copies(tmp_path: Path) -> None:
    ledger = TelemetryLedger(tmp_path / "summary_cache.db")

    initial = ledger.summary()
    initial["total_requests"] = 999
    initial["incidents_by_kind"]["loop_pivoted"] = 999

    assert ledger.summary()["total_requests"] == 0
    assert ledger.summary()["incidents_by_kind"] == {}

    ledger.record_request({"session_id": "cache-test", "prompt_tokens": 100, "cached_tokens": 75})
    assert ledger.summary()["total_requests"] == 1
    assert ledger.summary()["total_prompt_tokens"] == 100

    ledger.record_incident("cache-test", "loop_pivoted", "high", "Pivoted runaway loop")
    assert ledger.summary()["loops_halted"] == 1


def test_governance_attestation_reports_loops_prevented_from_loops_halted(tmp_path: Path) -> None:
    """#21.3D: Governance attestation reads loops_halted from ledger.summary() for loops_prevented."""
    ledger = TelemetryLedger(tmp_path / "gov_loops.db")
    verifier = SentinelVerifier(data_dir=tmp_path, ledger=ledger)
    policy = GuardrailPolicy()

    ledger.record_incident("s-loop", "loop_pivoted", "high", "Pivoted runaway loop")
    ledger.record_incident("s-loop", "breaker_tripped", "critical", "Tripped circuit breaker")

    summary = ledger.summary()
    assert summary["loops_halted"] == 2

    bundle = build_governance_attestation(policy, ledger, verifier, org_name="Acme")
    assert bundle["attestation"]["enforcement_totals"]["loops_prevented"] == 2


def test_time_machine_excludes_demo_sentinel_findings(tmp_path: Path) -> None:
    """Round 2 PBI Defect 2: Demo sentinel findings (is_demo=True) must never inflate Time Machine threats_would_block."""
    ledger = TelemetryLedger(tmp_path / "tm_demo.db")
    ledger.record_sentinel_finding(
        {
            "session_id": "demo-sim",
            "kind": "rug_pull_quarantined",
            "severity": "critical",
            "tool_name": "mcp__demo_tool",
            "summary": "Demo rug pull",
            "is_demo": True,
        }
    )
    cur = GuardrailPolicy(rug_pull_mode="audit")
    cand = GuardrailPolicy(rug_pull_mode="quarantine")
    diff = PolicyTimeMachine(ledger).simulate_blast_radius(cur, cand)
    assert diff.threats_would_block == 0
    assert diff.safe_to_auto_apply is False
