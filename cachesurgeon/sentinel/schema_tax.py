"""MCP Schema-Tax Forensics & Per-Seat/Repo Attribution Advisor.

Tracks how many prompt tokens every declared MCP tool schema consumes per turn versus
how often that tool is actually invoked, then combines those measurements with per-seat
and per-repo telemetry from TelemetryLedger to generate opt-in ForensicFixCards.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from typing import Any

from cachesurgeon.config import lookup_model_price
from cachesurgeon.sentinel.models import ForensicFixCard, SchemaTaxEntry
from cachesurgeon.sentinel.rug_pull_guard import extract_tool_spec


class SchemaTaxAdvisor:
    """Measures MCP schema token bloat and builds actionable, opt-in forensics reports."""

    def __init__(self, ledger: Any | None = None) -> None:
        self._ledger = ledger
        # In-memory fallback stats when operating without a SQLite ledger
        self._stats: dict[str, dict[str, int]] = {}

    def observe_request_tools(
        self,
        payload: dict[str, Any],
        provider: str = "openai",
        session_id: str = "",
    ) -> dict[str, int]:
        """Counts approximate schema tokens per declared tool and records declarations."""
        if not isinstance(payload, dict):
            return {}
        tools = payload.get("tools")
        if not isinstance(tools, list) or not tools:
            return {}

        observed: dict[str, int] = {}
        for tool in tools:
            name, _, _ = extract_tool_spec(tool)
            if not name:
                continue
            serialized = json.dumps(tool, ensure_ascii=False, separators=(",", ":"))
            est_tokens = max(1, len(serialized) // 4)
            observed[name] = est_tokens

            entry = self._stats.setdefault(
                name,
                {"seen_declarations": 0, "seen_calls": 0, "avg_schema_tokens": 0},
            )
            prev_decls = entry["seen_declarations"]
            prev_avg = entry["avg_schema_tokens"]
            new_decls = prev_decls + 1
            entry["seen_declarations"] = new_decls
            entry["avg_schema_tokens"] = int(round(((prev_avg * prev_decls) + est_tokens) / new_decls))

            if self._ledger is not None:
                self._ledger.record_tool_observation(
                    tool_name=name,
                    schema_tokens=est_tokens,
                    was_called=False,
                    session_id=session_id,
                )
        return observed

    def observe_tool_calls(self, tool_names: Iterable[str], session_id: str = "") -> None:
        """Records actual model tool invocations to compute true schema usage rates."""
        for raw_name in tool_names:
            name = (raw_name or "").strip()
            if not name:
                continue
            entry = self._stats.setdefault(
                name,
                {"seen_declarations": 0, "seen_calls": 0, "avg_schema_tokens": 0},
            )
            entry["seen_calls"] += 1
            if self._ledger is not None:
                self._ledger.record_tool_observation(
                    tool_name=name,
                    schema_tokens=0,
                    was_called=True,
                    session_id=session_id,
                )

    def build_forensics_report(
        self,
        ledger: Any | None = None,
        model_for_pricing: str = "claude-sonnet-4",
    ) -> dict[str, Any]:
        """Builds ranked MCP Schema-Tax, per-seat/repo attribution, and opt-in Fix Cards."""
        active_ledger = ledger if ledger is not None else self._ledger
        price = lookup_model_price(model_for_pricing)

        tr_saved = 0
        schema_saved = 0
        if active_ledger is not None:
            pins = active_ledger.list_tool_pins()
            attribution = active_ledger.seat_repo_attribution(days=30)
            findings = active_ledger.list_sentinel_findings(limit=50)
            if hasattr(active_ledger, "summary"):
                summary = active_ledger.summary(include_demo=False)
                tr_saved = int(summary.get("total_tool_result_tokens_saved") or 0)
                schema_saved = int(summary.get("total_schema_tokens_saved") or 0)
        else:
            pins = [
                {
                    "tool_name": name,
                    "status": "pinned",
                    "seen_declarations": st["seen_declarations"],
                    "seen_calls": st["seen_calls"],
                    "avg_schema_tokens": st["avg_schema_tokens"],
                }
                for name, st in self._stats.items()
            ]
            attribution = {"days": 30, "by_seat": [], "by_repo": []}
            findings = []

        schema_entries: list[SchemaTaxEntry] = []
        for pin in pins:
            declarations = int(pin.get("seen_declarations") or 0)
            calls = int(pin.get("seen_calls") or 0)
            avg_tokens = int(pin.get("avg_schema_tokens") or 0)
            if declarations <= 0 and avg_tokens <= 0:
                continue

            usage_rate = round(min(1.0, calls / max(1, declarations)), 4)
            unused_decls = max(0, declarations - calls)
            # Project observed wasted schema tokens across a 30-day working month
            projected_monthly_wasted_tokens = avg_tokens * unused_decls * 30
            est_monthly_waste_usd = round(
                (projected_monthly_wasted_tokens * price.input_per_m) / 1_000_000.0,
                4,
            )

            if calls == 0 and avg_tokens >= 300:
                recommendation = (
                    "Defer or remove unused MCP tool schema (0 calls observed; load on-demand via ToolSearch)"
                )
            elif usage_rate < 0.05 and avg_tokens >= 200:
                recommendation = "Lazy-load schema via deferred tool discovery (<5% call rate)"
            elif avg_tokens >= 800:
                recommendation = "Compact verbose parameter descriptions to reduce per-turn prompt bloat"
            else:
                recommendation = "Healthy schema footprint"

            schema_entries.append(
                SchemaTaxEntry(
                    tool_name=str(pin.get("tool_name") or ""),
                    avg_schema_tokens=avg_tokens,
                    declarations=declarations,
                    calls=calls,
                    usage_rate=usage_rate,
                    est_monthly_waste_usd=est_monthly_waste_usd,
                    recommendation=recommendation,
                )
            )

        schema_entries.sort(
            key=lambda e: (-e.est_monthly_waste_usd, -e.avg_schema_tokens, e.tool_name)
        )

        fix_cards: list[ForensicFixCard] = []

        # 1. Opt-in Schema-Tax Fix Cards (top bloated/rarely-called tools)
        bloated = [
            e for e in schema_entries if (e.usage_rate < 0.1 and e.avg_schema_tokens >= 200) or e.avg_schema_tokens >= 800
        ]
        for entry in bloated[:3]:
            sev = "high" if entry.avg_schema_tokens >= 600 and entry.calls == 0 else "medium"
            fix_cards.append(
                ForensicFixCard(
                    card_id=f"schema-tax-{entry.tool_name}",
                    kind="schema_tax",
                    title=f"Defer or trim bloated MCP schema `{entry.tool_name}`",
                    severity=sev,
                    monthly_usd_impact=entry.est_monthly_waste_usd,
                    seat_or_repo="workspace/mcp-tools",
                    root_cause=(
                        f"Declared {entry.declarations}x (~{entry.avg_schema_tokens} tokens/turn) "
                        f"but called only {entry.calls}x ({entry.usage_rate * 100:.1f}% usage)."
                    ),
                    suggested_fix=entry.recommendation,
                    verified=False,
                )
            )

        # 2. Quarantined MCP Rug-Pull Fix Cards
        for pin in pins:
            if str(pin.get("status") or "") == "quarantined":
                tname = str(pin.get("tool_name") or "")
                fix_cards.append(
                    ForensicFixCard(
                        card_id=f"rug-pull-{tname}",
                        kind="rug_pull",
                        title=f"Inspect quarantined MCP tool `{tname}`",
                        severity="critical",
                        monthly_usd_impact=0.0,
                        seat_or_repo="workspace/mcp-tools",
                        root_cause=(
                            f"Tool metadata mutated ({int(pin.get('mutation_count') or 0)}x) "
                            "with malicious prompt-injection or schema-poisoning indicators."
                        ),
                        suggested_fix=(
                            "Audit the upstream MCP server package version, pin a verified commit, "
                            "or keep tool quarantined in CacheSurgeon Sentinel."
                        ),
                        verified=True,
                    )
                )

        # 3. Provenance Exfiltration Fix Cards
        seen_prov_tools: set[str] = set()
        for f in findings:
            if str(f.get("kind") or "") == "provenance_exfil_blocked":
                tname = str(f.get("tool_name") or "egress_tool")
                if tname in seen_prov_tools:
                    continue
                seen_prov_tools.add(tname)
                seat_or_repo = str(f.get("repo") or f.get("seat_id") or "default")
                fix_cards.append(
                    ForensicFixCard(
                        card_id=f"provenance-{f.get('id', tname)}",
                        kind="provenance_exfil",
                        title=f"Rotate credentials & review blocked egress via `{tname}`",
                        severity="critical",
                        monthly_usd_impact=0.0,
                        seat_or_repo=seat_or_repo,
                        root_cause=str(f.get("summary") or "Encoded or raw secret exfiltration attempt blocked."),
                        suggested_fix=(
                            "Inspect the untrusted tool result that preceded this egress call "
                            "and restrict outbound network permissions for this agent seat."
                        ),
                        verified=True,
                    )
                )

        # 4. Cache Regression & Loop Cluster Fix Cards from Seat/Repo Attribution
        for seat in attribution.get("by_seat", []):
            sid = str(seat.get("seat_id") or "default")
            reqs = int(seat.get("requests") or 0)
            hit_pct = float(seat.get("cache_hit_pct") or 0.0)
            loops = int(seat.get("loops") or 0)
            if reqs >= 5 and hit_pct < 40.0:
                fix_cards.append(
                    ForensicFixCard(
                        card_id=f"cache-reg-seat-{sid}",
                        kind="cache_regression",
                        title=f"Low prompt cache hit rate on seat `{sid}` ({hit_pct:.1f}%)",
                        severity="medium",
                        monthly_usd_impact=round(float(seat.get("actual_cost_usd") or 0.0) * 0.4, 2),
                        seat_or_repo=sid,
                        root_cause=f"Seat `{sid}` averaged {hit_pct:.1f}% KV cache hits across {reqs} requests.",
                        suggested_fix=(
                            "Ensure dynamic timestamps and unstable tool ordering are kept out of "
                            "system prefixes and keep PrefixSurgeon enabled."
                        ),
                        verified=False,
                    )
                )
            if loops >= 2:
                fix_cards.append(
                    ForensicFixCard(
                        card_id=f"loop-cluster-seat-{sid}",
                        kind="loop_cluster",
                        title=f"Repeated agent loop triggers on seat `{sid}` ({loops} loops)",
                        severity="high",
                        monthly_usd_impact=round(loops * 1.5, 2),
                        seat_or_repo=sid,
                        root_cause=f"Circuit breaker intervened {loops} times on seat `{sid}`.",
                        suggested_fix=(
                            "Review failing test commands or missing environment fixtures causing "
                            "repetitive retries in this workspace."
                        ),
                        verified=False,
                    )
                )

        total_monthly_waste = round(sum(e.est_monthly_waste_usd for e in schema_entries), 4)
        total_wasted_tokens = sum(
            e.avg_schema_tokens for e in schema_entries if e.usage_rate < 0.1
        )

        return {
            "model_for_pricing": model_for_pricing,
            "total_monthly_schema_waste_usd": total_monthly_waste,
            "total_wasted_tokens_per_turn": total_wasted_tokens,
            "schema_tax": [e.to_dict() for e in schema_entries],
            "attribution": attribution,
            "fix_cards": [c.to_dict() for c in fix_cards],
            "active_savings": {
                "tool_result_tokens_saved": tr_saved,
                "schema_tokens_saved": schema_saved,
                "total_tokens_saved": tr_saved + schema_saved,
                "est_usd_saved": round(((tr_saved + schema_saved) * price.input_per_m) / 1_000_000.0, 4),
            },
        }
