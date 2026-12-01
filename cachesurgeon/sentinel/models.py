"""Frozen data contracts for CacheSurgeon Sentinel."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True)
class ToolDriftVerdict:
    tool_name: str
    status: str  # pinned | quarantined | approved
    prev_hash: str
    new_hash: str
    risk_score: float
    reasons: list[str] = field(default_factory=list)
    diff_preview: str = ""
    action_taken: str = "unchanged"  # unchanged | first_pin | auto_repinned | quarantined | audited

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ProvenanceAlert:
    session_id: str
    tool_name: str
    rule: str
    severity: str
    matched_artifact: str
    transform_type: str  # raw_vault_token | base64 | hex | url_encoded | sensitive_path | untrusted_injection_chain
    causal_chain: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class SchemaTaxEntry:
    tool_name: str
    avg_schema_tokens: int
    declarations: int
    calls: int
    usage_rate: float
    est_monthly_waste_usd: float
    recommendation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ForensicFixCard:
    card_id: str
    kind: str  # schema_tax | rug_pull | provenance_exfil | cache_regression | loop_cluster
    title: str
    severity: str
    monthly_usd_impact: float
    seat_or_repo: str
    root_cause: str
    suggested_fix: str
    verified: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class VerificationResult:
    verification_id: str
    target_kind: str
    target_id: str
    rounds_run: int
    benign_replay_total: int
    benign_false_positives: int
    exploit_suite_total: int
    exploit_blocked: int
    token_delta_estimate: int
    monthly_usd_delta: float
    passed: bool
    receipt_token: str = ""
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
