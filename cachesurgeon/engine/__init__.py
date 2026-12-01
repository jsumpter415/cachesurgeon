"""Core active protection and acceleration engines for CacheSurgeon."""

from cachesurgeon.engine.cascade_router import CascadeRouter, RouteDecision, same_family_fallback
from cachesurgeon.engine.circuit_breaker import BreakerVerdict, CircuitBreaker
from cachesurgeon.engine.prefix_surgeon import (
    PrefixHealReport,
    PrefixSurgeon,
    extract_cache_isolation_hash,
)
from cachesurgeon.engine.secret_vault import SecretRedactionReport, SecretVault, StreamRehydrator
from cachesurgeon.engine.tool_firewall import BlockedToolCall, ToolCallFirewall, ToolFirewallReport
from cachesurgeon.engine.ttl_warmer import KeepAliveDecision, PassiveTTLAnalyzer, TTLCacheWarmer

__all__ = [
    "BlockedToolCall",
    "BreakerVerdict",
    "CascadeRouter",
    "CircuitBreaker",
    "KeepAliveDecision",
    "PassiveTTLAnalyzer",
    "PrefixHealReport",
    "PrefixSurgeon",
    "RouteDecision",
    "SecretRedactionReport",
    "SecretVault",
    "TTLCacheWarmer",
    "ToolCallFirewall",
    "ToolFirewallReport",
    "extract_cache_isolation_hash",
    "same_family_fallback",
]
