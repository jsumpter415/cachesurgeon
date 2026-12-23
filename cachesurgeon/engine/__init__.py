"""Core active protection and acceleration engines for CacheSurgeon."""

from cachesurgeon.engine.approval_queue import ApprovalQueue, ApprovalRecord
from cachesurgeon.engine.cascade_router import CascadeRouter, RouteDecision, same_family_fallback
from cachesurgeon.engine.circuit_breaker import BreakerVerdict, CircuitBreaker
from cachesurgeon.engine.compat_normalizer import CompatNormalizationReport, CompatibilityNormalizer
from cachesurgeon.engine.policy_pack import PolicyPack, extract_mcp_tool_annotations, load_policy_pack
from cachesurgeon.engine.prefix_surgeon import (
    PrefixHealReport,
    PrefixSurgeon,
    extract_cache_isolation_hash,
)
from cachesurgeon.engine.secret_vault import SecretRedactionReport, SecretVault, StreamRehydrator
from cachesurgeon.engine.tool_firewall import BlockedToolCall, ToolCallFirewall, ToolFirewallReport
from cachesurgeon.engine.ttl_warmer import KeepAliveDecision, PassiveTTLAnalyzer, TTLCacheWarmer

__all__ = [
    "ApprovalQueue",
    "ApprovalRecord",
    "BlockedToolCall",
    "BreakerVerdict",
    "CascadeRouter",
    "CircuitBreaker",
    "CompatNormalizationReport",
    "CompatibilityNormalizer",
    "KeepAliveDecision",
    "PassiveTTLAnalyzer",
    "PolicyPack",
    "PrefixHealReport",
    "PrefixSurgeon",
    "RouteDecision",
    "SecretRedactionReport",
    "SecretVault",
    "TTLCacheWarmer",
    "ToolCallFirewall",
    "ToolFirewallReport",
    "extract_cache_isolation_hash",
    "extract_mcp_tool_annotations",
    "load_policy_pack",
    "same_family_fallback",
]
