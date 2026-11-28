"""Tests for PrefixSurgeon tool canonicalization, timestamp relocation, and Anthropic breakpoints."""

from __future__ import annotations

from cachesurgeon.engine.prefix_surgeon import PrefixSurgeon


def test_openai_prefix_healing_stabilizes_shuffled_tools_and_timestamps() -> None:
    surgeon = PrefixSurgeon()
    req_1 = {
        "model": "gpt-4.1",
        "tools": [
            {"type": "function", "function": {"name": "z_tool", "parameters": {"b": 2, "a": 1}}},
            {"type": "function", "function": {"name": "a_tool", "parameters": {"y": 9, "x": 8}}},
        ],
        "messages": [
            {"role": "system", "content": "Agent rules. Time: 2026-11-28T05:10:01Z request_id: req-aaa11111"},
            {"role": "user", "content": "Inspect app.py"},
        ],
    }
    req_2 = {
        "model": "gpt-4.1",
        "tools": [
            {"type": "function", "function": {"name": "a_tool", "parameters": {"x": 8, "y": 9}}},
            {"type": "function", "function": {"name": "z_tool", "parameters": {"a": 1, "b": 2}}},
        ],
        "messages": [
            {"role": "system", "content": "Agent rules. Time: 2026-11-28T05:42:59Z request_id: req-bbb22222"},
            {"role": "user", "content": "Run pytest"},
        ],
    }

    healed_1, rep_1 = surgeon.heal(req_1, provider="openai", session_id="s1")
    healed_2, rep_2 = surgeon.heal(req_2, provider="openai", session_id="s1")

    assert healed_1["tools"][0]["function"]["name"] == "a_tool"
    assert healed_2["tools"][0]["function"]["name"] == "a_tool"
    assert "relocated_volatile_system_metadata" in rep_1.fixes_applied
    assert "2026-11-28T05:00:00" in healed_1["messages"][0]["content"]
    assert "relocated dynamic metadata" in healed_1["messages"][-1]["content"]

    assert rep_1.raw_prefix_hash != rep_2.raw_prefix_hash
    assert rep_1.healed_prefix_hash == rep_2.healed_prefix_hash
    assert rep_2.cache_miss_prevented is True


def test_anthropic_cache_control_injection() -> None:
    surgeon = PrefixSurgeon()
    req = {
        "model": "claude-sonnet-4",
        "system": "You are an autonomous coding agent. " * 15 + "Time: 2026-11-28T05:11:12Z",
        "tools": [{"name": "bash", "input_schema": {"type": "object"}}],
        "messages": [{"role": "user", "content": "Fix bug"}],
    }
    healed, rep = surgeon.heal(req, provider="anthropic", session_id="a1")

    assert "injected_anthropic_cache_control" in rep.fixes_applied
    assert isinstance(healed["system"], list)
    assert healed["system"][-1]["cache_control"] == {"type": "ephemeral"}
    assert healed["tools"][-1]["cache_control"] == {"type": "ephemeral"}
