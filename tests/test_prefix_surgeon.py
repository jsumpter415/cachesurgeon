"""Tests for PrefixSurgeon tool canonicalization, timestamp relocation, and Anthropic breakpoints."""

from __future__ import annotations

import json

from cachesurgeon.engine.prefix_surgeon import PrefixSurgeon, _extract_protected_tool_names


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


def test_anthropic_cache_control_respects_4_breakpoint_limit() -> None:
    surgeon = PrefixSurgeon()
    req_with_3 = {
        "model": "claude-sonnet-4",
        "system": "You are an autonomous coding agent. " * 15,
        "tools": [{"name": "bash", "input_schema": {"type": "object"}}],
        "messages": [
            {"role": "user", "content": [{"type": "text", "text": "m1", "cache_control": {"type": "ephemeral"}}]},
            {"role": "user", "content": [{"type": "text", "text": "m2", "cache_control": {"type": "ephemeral"}}]},
            {"role": "user", "content": [{"type": "text", "text": "m3", "cache_control": {"type": "ephemeral"}}]},
        ],
    }
    healed_3, rep_3 = surgeon.heal(req_with_3, provider="anthropic", session_id="a-cap-3")
    assert "injected_anthropic_cache_control" in rep_3.fixes_applied
    assert healed_3["system"][-1]["cache_control"] == {"type": "ephemeral"}
    assert "cache_control" not in healed_3["tools"][-1]

    req_with_4 = {
        "model": "claude-sonnet-4",
        "system": "You are an autonomous coding agent. " * 15,
        "tools": [{"name": "bash", "input_schema": {"type": "object"}}],
        "messages": [
            {"role": "user", "content": [{"type": "text", "text": f"m{i}", "cache_control": {"type": "ephemeral"}}]}
            for i in range(4)
        ],
    }
    healed_4, rep_4 = surgeon.heal(req_with_4, provider="anthropic", session_id="a-cap-4")
    assert "injected_anthropic_cache_control" not in rep_4.fixes_applied
    assert isinstance(healed_4["system"], str)
    assert "cache_control" not in healed_4["tools"][-1]


def test_prefix_surgeon_evicts_sessions_beyond_max_lru() -> None:
    surgeon = PrefixSurgeon(max_sessions=3)
    for i in range(5):
        surgeon.heal({"messages": [{"role": "user", "content": f"hi {i}"}]}, session_id=f"s{i}")
    assert len(surgeon._last_hashes) == 3
    assert "s0" not in surgeon._last_hashes
    assert "s1" not in surgeon._last_hashes
    assert "s4" in surgeon._last_hashes



def _openai_chat_tool(name: str, desc: str = "tool description") -> dict:
    return {
        "type": "function",
        "function": {
            "name": name,
            "description": desc,
            "parameters": {"type": "object", "properties": {"q": {"type": "string"}}},
        },
    }


def _anthropic_tool(name: str, desc: str = "tool description") -> dict:
    return {
        "name": name,
        "description": desc,
        "input_schema": {"type": "object", "properties": {"q": {"type": "string"}}},
    }


def _responses_tool(name: str, desc: str = "tool description") -> dict:
    return {
        "type": "function",
        "name": name,
        "description": desc,
        "parameters": {"type": "object", "properties": {"q": {"type": "string"}}},
    }


def test_schema_pruning_off_is_noop() -> None:
    surgeon = PrefixSurgeon()
    req = {
        "model": "gpt-4.1",
        "tools": [_openai_chat_tool("bash"), _openai_chat_tool("mcp__firecrawl__scrape")],
        "messages": [{"role": "user", "content": "hi"}],
    }
    healed, rep = surgeon.heal(
        req,
        provider="openai",
        session_id="prune-off",
        schema_pruning_mode="off",
        tool_allowlist=("bash",),
        tool_denylist=("*",),
    )
    assert len(healed["tools"]) == 2
    assert rep.pruned_tools == []
    assert rep.estimated_schema_tokens_pruned == 0
    assert "pruned_mcp_tool_schemas" not in rep.fixes_applied


def test_schema_pruning_allowlist_exact_wildcard_and_empty_failsafe() -> None:
    surgeon = PrefixSurgeon()
    dropped_1 = _openai_chat_tool("mcp__github__list_issues")
    dropped_2 = _openai_chat_tool("mcp__slack__post_message")
    req = {
        "model": "gpt-4.1",
        "tools": [
            dropped_2,
            _openai_chat_tool("mcp__firecrawl__scrape"),
            _openai_chat_tool("bash"),
            dropped_1,
            _openai_chat_tool("mcp__firecrawl__crawl"),
        ],
        "messages": [{"role": "user", "content": "hi"}],
    }

    # Empty allowlist must fail safe as a no-op
    healed_empty, rep_empty = surgeon.heal(
        req,
        provider="openai",
        session_id="prune-allow-empty",
        schema_pruning_mode="allowlist",
        tool_allowlist=(),
    )
    assert len(healed_empty["tools"]) == 5
    assert rep_empty.pruned_tools == []
    assert rep_empty.estimated_schema_tokens_pruned == 0
    assert "pruned_mcp_tool_schemas" not in rep_empty.fixes_applied

    # Exact + wildcard allowlist
    healed, rep = surgeon.heal(
        req,
        provider="openai",
        session_id="prune-allow",
        schema_pruning_mode="allowlist",
        tool_allowlist=("bash", "mcp__firecrawl__*"),
    )
    kept_names = [t["function"]["name"] for t in healed["tools"]]
    assert kept_names == ["bash", "mcp__firecrawl__crawl", "mcp__firecrawl__scrape"]
    assert rep.pruned_tools == ["mcp__github__list_issues", "mcp__slack__post_message"]
    expected_tokens = sum(
        max(1, len(json.dumps(t, ensure_ascii=False)) // 4) for t in (dropped_2, dropped_1)
    )
    assert rep.estimated_schema_tokens_pruned == expected_tokens
    assert "pruned_mcp_tool_schemas" in rep.fixes_applied


def test_schema_pruning_denylist() -> None:
    surgeon = PrefixSurgeon()
    req = {
        "model": "gpt-4.1",
        "tools": [
            _openai_chat_tool("bash"),
            _openai_chat_tool("mcp__firecrawl__scrape"),
            _openai_chat_tool("mcp__firecrawl__crawl"),
            _openai_chat_tool("read_file"),
        ],
        "messages": [{"role": "user", "content": "hi"}],
    }
    healed, rep = surgeon.heal(
        req,
        provider="openai",
        session_id="prune-deny",
        schema_pruning_mode="denylist",
        tool_denylist=("mcp__firecrawl__*", "read_file"),
    )
    assert [t["function"]["name"] for t in healed["tools"]] == ["bash"]
    assert rep.pruned_tools == ["mcp__firecrawl__crawl", "mcp__firecrawl__scrape", "read_file"]
    assert rep.estimated_schema_tokens_pruned > 0
    assert "pruned_mcp_tool_schemas" in rep.fixes_applied


def test_schema_pruning_protects_tool_choice_across_all_protocols() -> None:
    surgeon = PrefixSurgeon()

    # 1. Anthropic: {"type": "tool", "name": X}
    anth_req = {
        "model": "claude-sonnet-4",
        "tools": [_anthropic_tool("bash"), _anthropic_tool("mcp__jira__search")],
        "tool_choice": {"type": "tool", "name": "mcp__jira__search"},
        "messages": [{"role": "user", "content": "check ticket"}],
    }
    anth_healed, anth_rep = surgeon.heal(
        anth_req,
        provider="anthropic",
        session_id="tc-anth",
        schema_pruning_mode="denylist",
        tool_denylist=("mcp__jira__*", "bash"),
    )
    assert [t["name"] for t in anth_healed["tools"]] == ["mcp__jira__search"]
    assert anth_rep.pruned_tools == ["bash"]

    # 2. OpenAI Chat: {"type": "function", "function": {"name": X}}
    chat_req = {
        "model": "gpt-4.1",
        "tools": [_openai_chat_tool("bash"), _openai_chat_tool("mcp__jira__search")],
        "tool_choice": {"type": "function", "function": {"name": "mcp__jira__search"}},
        "messages": [{"role": "user", "content": "check ticket"}],
    }
    chat_healed, chat_rep = surgeon.heal(
        chat_req,
        provider="openai",
        api_style="chat_completions",
        session_id="tc-chat",
        schema_pruning_mode="allowlist",
        tool_allowlist=("bash",),
    )
    assert [t["function"]["name"] for t in chat_healed["tools"]] == ["bash", "mcp__jira__search"]
    assert chat_rep.pruned_tools == []

    # 3a. OpenAI Responses: {"type": "function", "name": X}
    resp_fn_req = {
        "model": "gpt-4.1",
        "tools": [_responses_tool("bash"), _responses_tool("mcp__jira__search")],
        "tool_choice": {"type": "function", "name": "mcp__jira__search"},
        "input": [{"role": "user", "content": "check ticket"}],
    }
    resp_fn_healed, resp_fn_rep = surgeon.heal(
        resp_fn_req,
        provider="openai",
        api_style="responses",
        session_id="tc-resp-fn",
        schema_pruning_mode="denylist",
        tool_denylist=("mcp__*",),
    )
    assert [t["name"] for t in resp_fn_healed["tools"]] == ["bash", "mcp__jira__search"]
    assert resp_fn_rep.pruned_tools == []

    # 3b. OpenAI Responses: {"type": "allowed_tools", "tools": [{"name": X}, ...]}
    resp_allowed_req = {
        "model": "gpt-4.1",
        "tools": [
            _responses_tool("bash"),
            _responses_tool("mcp__jira__search"),
            _responses_tool("mcp__slack__send"),
        ],
        "tool_choice": {
            "type": "allowed_tools",
            "mode": "auto",
            "tools": [{"type": "function", "name": "mcp__jira__search"}],
        },
        "input": [{"role": "user", "content": "check ticket"}],
    }
    resp_allowed_healed, resp_allowed_rep = surgeon.heal(
        resp_allowed_req,
        provider="openai",
        api_style="responses",
        session_id="tc-resp-allowed",
        schema_pruning_mode="allowlist",
        tool_allowlist=("bash",),
    )
    assert [t["name"] for t in resp_allowed_healed["tools"]] == ["bash", "mcp__jira__search"]
    assert resp_allowed_rep.pruned_tools == ["mcp__slack__send"]


def test_schema_pruning_protects_history_tool_calls_across_all_protocols() -> None:
    surgeon = PrefixSurgeon()

    # Anthropic tool_use block in history
    anth_req = {
        "model": "claude-sonnet-4",
        "tools": [
            _anthropic_tool("bash"),
            _anthropic_tool("mcp__db__query"),
            _anthropic_tool("mcp__unused__noop"),
        ],
        "messages": [
            {"role": "user", "content": "query users"},
            {
                "role": "assistant",
                "content": [
                    {"type": "tool_use", "id": "tu_1", "name": "mcp__db__query", "input": {"sql": "SELECT 1"}}
                ],
            },
            {
                "role": "user",
                "content": [{"type": "tool_result", "tool_use_id": "tu_1", "content": "ok"}],
            },
        ],
    }
    assert _extract_protected_tool_names(anth_req, "anthropic") == {"mcp__db__query"}
    anth_healed, anth_rep = surgeon.heal(
        anth_req,
        provider="anthropic",
        session_id="hist-anth",
        schema_pruning_mode="allowlist",
        tool_allowlist=("bash",),
    )
    assert [t["name"] for t in anth_healed["tools"]] == ["bash", "mcp__db__query"]
    assert anth_rep.pruned_tools == ["mcp__unused__noop"]

    # OpenAI Chat assistant tool_calls in history
    chat_req = {
        "model": "gpt-4.1",
        "tools": [
            _openai_chat_tool("bash"),
            _openai_chat_tool("mcp__db__query"),
            _openai_chat_tool("mcp__unused__noop"),
        ],
        "messages": [
            {"role": "user", "content": "query users"},
            {
                "role": "assistant",
                "tool_calls": [
                    {"id": "call_1", "type": "function", "function": {"name": "mcp__db__query", "arguments": "{}"}}
                ],
            },
            {"role": "tool", "tool_call_id": "call_1", "content": "ok"},
        ],
    }
    assert _extract_protected_tool_names(chat_req, "openai", "chat_completions") == {"mcp__db__query"}
    chat_healed, chat_rep = surgeon.heal(
        chat_req,
        provider="openai",
        api_style="chat_completions",
        session_id="hist-chat",
        schema_pruning_mode="denylist",
        tool_denylist=("mcp__*",),
    )
    assert [t["function"]["name"] for t in chat_healed["tools"]] == ["bash", "mcp__db__query"]
    assert chat_rep.pruned_tools == ["mcp__unused__noop"]

    # OpenAI Responses function_call and custom_tool_call in input history
    resp_req = {
        "model": "gpt-4.1",
        "tools": [
            _responses_tool("bash"),
            _responses_tool("mcp__db__query"),
            _responses_tool("apply_patch"),
            _responses_tool("mcp__unused__noop"),
        ],
        "input": [
            {"role": "user", "content": "run tools"},
            {"type": "function_call", "call_id": "c1", "name": "mcp__db__query", "arguments": "{}"},
            {"type": "function_call_output", "call_id": "c1", "output": "ok"},
            {"type": "custom_tool_call", "call_id": "c2", "name": "apply_patch", "input": "***"},
            {"type": "custom_tool_call_output", "call_id": "c2", "output": "patched"},
        ],
    }
    assert _extract_protected_tool_names(resp_req, "openai", "responses") == {
        "mcp__db__query",
        "apply_patch",
    }
    resp_healed, resp_rep = surgeon.heal(
        resp_req,
        provider="openai",
        api_style="responses",
        session_id="hist-resp",
        schema_pruning_mode="allowlist",
        tool_allowlist=("bash",),
    )
    assert [t["name"] for t in resp_healed["tools"]] == ["apply_patch", "bash", "mcp__db__query"]
    assert resp_rep.pruned_tools == ["mcp__unused__noop"]


def test_schema_pruning_removes_empty_tools_key_when_all_dropped() -> None:
    surgeon = PrefixSurgeon()
    req = {
        "model": "gpt-4.1",
        "tools": [_openai_chat_tool("mcp__a__one"), _openai_chat_tool("mcp__b__two")],
        "messages": [{"role": "user", "content": "hi"}],
    }
    healed, rep = surgeon.heal(
        req,
        provider="openai",
        session_id="prune-all",
        schema_pruning_mode="denylist",
        tool_denylist=("mcp__*",),
    )
    assert "tools" not in healed
    assert rep.pruned_tools == ["mcp__a__one", "mcp__b__two"]
    assert rep.estimated_schema_tokens_pruned > 0
    assert "pruned_mcp_tool_schemas" in rep.fixes_applied


def test_anthropic_cache_control_placement_after_pruning() -> None:
    surgeon = PrefixSurgeon()
    # Original last tool carries cache_control and gets pruned; breakpoint must move to new last kept tool.
    dropped_with_cc = _anthropic_tool("mcp__unused__z")
    dropped_with_cc["cache_control"] = {"type": "ephemeral"}
    req = {
        "model": "claude-sonnet-4",
        "system": "You are an autonomous coding agent. " * 15,
        "tools": [
            _anthropic_tool("bash"),
            _anthropic_tool("read_file"),
            dropped_with_cc,
        ],
        "messages": [{"role": "user", "content": "Fix bug"}],
    }
    healed, rep = surgeon.heal(
        req,
        provider="anthropic",
        session_id="anth-prune-cc",
        schema_pruning_mode="allowlist",
        tool_allowlist=("bash", "read_file"),
    )
    assert "pruned_mcp_tool_schemas" in rep.fixes_applied
    assert "injected_anthropic_cache_control" in rep.fixes_applied
    assert [t["name"] for t in healed["tools"]] == ["bash", "read_file"]
    assert healed["system"][-1]["cache_control"] == {"type": "ephemeral"}
    assert "cache_control" not in healed["tools"][0]
    assert healed["tools"][-1]["cache_control"] == {"type": "ephemeral"}


def test_schema_pruning_healed_prefix_hash_stability_across_turns() -> None:
    surgeon = PrefixSurgeon()
    turn_1 = {
        "model": "gpt-4.1",
        "tools": [
            _openai_chat_tool("bash"),
            _openai_chat_tool("mcp__dynamic__v1", desc="ephemeral tool v1"),
        ],
        "messages": [
            {"role": "system", "content": "Static system rules."},
            {"role": "user", "content": "Turn 1"},
        ],
    }
    turn_2 = {
        "model": "gpt-4.1",
        "tools": [
            _openai_chat_tool("mcp__dynamic__v2", desc="different tool v2 with longer description"),
            _openai_chat_tool("bash"),
            _openai_chat_tool("mcp__extra__v3"),
        ],
        "messages": [
            {"role": "system", "content": "Static system rules."},
            {"role": "user", "content": "Turn 1"},
            {"role": "assistant", "content": "Done."},
            {"role": "user", "content": "Turn 2"},
        ],
    }

    _, rep_1 = surgeon.heal(
        turn_1,
        provider="openai",
        session_id="stable-prune",
        schema_pruning_mode="allowlist",
        tool_allowlist=("bash",),
    )
    _, rep_2 = surgeon.heal(
        turn_2,
        provider="openai",
        session_id="stable-prune",
        schema_pruning_mode="allowlist",
        tool_allowlist=("bash",),
    )

    assert rep_1.raw_prefix_hash != rep_2.raw_prefix_hash
    assert rep_1.healed_prefix_hash == rep_2.healed_prefix_hash
    assert rep_2.previous_raw_matched is False
    assert rep_2.previous_healed_matched is True
    assert rep_2.cache_miss_prevented is True



def test_schema_pruning_protects_responses_custom_tool_choice() -> None:
    surgeon = PrefixSurgeon()
    req = {
        "model": "gpt-4.1",
        "tools": [
            _responses_tool("bash"),
            {"type": "custom", "name": "apply_patch", "description": "custom patch tool"},
            _responses_tool("mcp__slack__send"),
        ],
        "tool_choice": {"type": "custom", "name": "apply_patch"},
        "input": [{"role": "user", "content": "patch file"}],
    }
    assert _extract_protected_tool_names(req, "openai", "responses") == {"apply_patch"}
    healed, rep = surgeon.heal(
        req,
        provider="openai",
        api_style="responses",
        session_id="tc-resp-custom",
        schema_pruning_mode="allowlist",
        tool_allowlist=("bash",),
    )
    assert [t["name"] for t in healed["tools"]] == ["apply_patch", "bash"]
    assert rep.pruned_tools == ["mcp__slack__send"]


def test_volatile_system_metadata_without_user_message_uses_stabilized_tag() -> None:
    surgeon = PrefixSurgeon()

    # OpenAI Chat without any user message
    chat_req = {
        "model": "gpt-4.1",
        "messages": [
            {"role": "system", "content": "Rules. Time: 2026-11-28T05:10:01Z request_id: req-11112222"},
            {"role": "assistant", "content": "Ready."},
        ],
    }
    chat_healed, chat_rep = surgeon.heal(chat_req, provider="openai", session_id="no-user-chat")
    assert "stabilized_volatile_system_metadata" in chat_rep.fixes_applied
    assert "relocated_volatile_system_metadata" not in chat_rep.fixes_applied
    assert "2026-11-28T05:00:00" in chat_healed["messages"][0]["content"]

    # Anthropic without any user message
    anth_req = {
        "model": "claude-sonnet-4",
        "system": "Rules. Time: 2026-11-28T05:10:01Z request_id: req-33334444",
        "messages": [{"role": "assistant", "content": [{"type": "text", "text": "Ready."}]}],
    }
    anth_healed, anth_rep = surgeon.heal(anth_req, provider="anthropic", session_id="no-user-anth")
    assert "stabilized_volatile_system_metadata" in anth_rep.fixes_applied
    assert "relocated_volatile_system_metadata" not in anth_rep.fixes_applied
    assert "2026-11-28T05:00:00" in anth_healed["system"]


def test_relocated_snippets_over_six_includes_omission_indicator() -> None:
    surgeon = PrefixSurgeon()
    ts_lines = " ".join(
        f"2026-11-28T05:10:0{i}Z" for i in range(8)
    )
    req = {
        "model": "gpt-4.1",
        "messages": [
            {"role": "system", "content": f"Static prefix. {ts_lines}"},
            {"role": "user", "content": "Hello"},
        ],
    }
    healed, rep = surgeon.heal(req, provider="openai", session_id="over-6-relocated")
    assert len(rep.relocated_snippets) == 8
    assert "relocated_volatile_system_metadata" in rep.fixes_applied
    user_content = healed["messages"][-1]["content"]
    assert "... (+2 more relocated snippets)" in user_content
    assert "timestamp=2026-11-28T05:10:00Z" in user_content
    assert "timestamp=2026-11-28T05:10:05Z" in user_content
    assert "timestamp=2026-11-28T05:10:06Z" not in user_content
