"""Zero-dependency policy-as-code loader for ToolCallFirewall & GuardrailPolicy.

Loads YAML (via PyYAML when installed, or a clean zero-dependency YAML subset fallback)
or JSON policy packs with profile inheritance, glob tool allow/deny lists, severity/rule
action overrides, custom regex rules, and MCP tool annotation extraction.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

VALID_ACTIONS = frozenset({"allow", "audit", "require_approval", "block"})

_INT_RE = re.compile(r"^[+-]?(?:0|[1-9][0-9]*)$")
_FLOAT_RE = re.compile(r"^[+-]?(?:[0-9]+\.[0-9]*|\.[0-9]+|[0-9]+(?:[eE][+-]?[0-9]+)|[0-9]+\.[0-9]*[eE][+-]?[0-9]+)$")
_ANNOTATION_HINT_KEYS = ("destructiveHint", "readOnlyHint")


@dataclass(frozen=True)
class CustomFirewallRule:
    name: str
    pattern: re.Pattern[str]
    raw_pattern: str
    severity: str = "high"
    action: str = "block"
    tools: tuple[str, ...] = ()


@dataclass
class PolicyPack:
    source_path: str = ""
    profile: str = ""
    policy_overrides: dict[str, Any] = field(default_factory=dict)
    read_only_mode: bool = False
    firewall_tool_allowlist: tuple[str, ...] = ()
    firewall_tool_denylist: tuple[str, ...] = ()
    severity_overrides: dict[str, str] = field(default_factory=dict)
    custom_rules: tuple[CustomFirewallRule, ...] = ()
    canonical_hash: str = ""
    team_policies: dict[str, dict[str, Any]] = field(default_factory=dict)
    role_policies: dict[str, dict[str, Any]] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Zero-dependency YAML subset parser
# ---------------------------------------------------------------------------


def _strip_yaml_comment(line: str, line_no: int) -> str:
    """Strips `#` comments outside single/double quotes and verifies quote closure."""
    in_single = False
    in_double = False
    escaped = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if in_double:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
        elif in_single:
            if ch == "'":
                if i + 1 < n and line[i + 1] == "'":
                    i += 1
                else:
                    in_single = False
        else:
            if ch == '"':
                in_double = True
            elif ch == "'":
                in_single = True
            elif ch == "#" and (i == 0 or line[i - 1] in (" ", "\t")):
                return line[:i].rstrip()
        i += 1
    if in_single or in_double:
        raise ValueError(f"Line {line_no}: unterminated quoted string")
    return line.rstrip()


def _parse_double_quoted(text: str, pos: int, line_no: int) -> tuple[str, int]:
    """Parses a double-quoted string starting at `pos` with standard escape sequences."""
    out: list[str] = []
    i = pos + 1
    n = len(text)
    simple_escapes = {
        '"': '"',
        "\\": "\\",
        "/": "/",
        "b": "\b",
        "f": "\f",
        "n": "\n",
        "r": "\r",
        "t": "\t",
        "0": "\0",
        "'": "'",
        " ": " ",
    }
    while i < n:
        ch = text[i]
        if ch == "\\":
            i += 1
            if i >= n:
                raise ValueError(f"Line {line_no}: trailing backslash in double-quoted string")
            esc = text[i]
            if esc in simple_escapes:
                out.append(simple_escapes[esc])
                i += 1
            elif esc == "u":
                hex_part = text[i + 1 : i + 5]
                if len(hex_part) != 4:
                    raise ValueError(f"Line {line_no}: invalid \\u escape")
                try:
                    out.append(chr(int(hex_part, 16)))
                except ValueError as exc:
                    raise ValueError(f"Line {line_no}: invalid \\u escape '{hex_part}'") from exc
                i += 5
            elif esc == "x":
                hex_part = text[i + 1 : i + 3]
                if len(hex_part) != 2:
                    raise ValueError(f"Line {line_no}: invalid \\x escape")
                try:
                    out.append(chr(int(hex_part, 16)))
                except ValueError as exc:
                    raise ValueError(f"Line {line_no}: invalid \\x escape '{hex_part}'") from exc
                i += 3
            else:
                raise ValueError(f"Line {line_no}: unknown escape '\\{esc}'")
        elif ch == '"':
            return "".join(out), i + 1
        else:
            out.append(ch)
            i += 1
    raise ValueError(f"Line {line_no}: unterminated double-quoted string")


def _parse_single_quoted(text: str, pos: int, line_no: int) -> tuple[str, int]:
    """Parses a single-quoted YAML string starting at `pos` with `''` escaping."""
    out: list[str] = []
    i = pos + 1
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "'":
            if i + 1 < n and text[i + 1] == "'":
                out.append("'")
                i += 2
            else:
                return "".join(out), i + 1
        else:
            out.append(ch)
            i += 1
    raise ValueError(f"Line {line_no}: unterminated single-quoted string")


def _coerce_scalar(raw: str) -> Any:
    s = raw.strip()
    if not s or s.lower() in ("null", "none") or s == "~":
        return None
    low = s.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if _INT_RE.match(s):
        return int(s)
    if _FLOAT_RE.match(s):
        return float(s)
    return s


def _skip_ws(text: str, pos: int) -> int:
    n = len(text)
    while pos < n and text[pos] in (" ", "\t"):
        pos += 1
    return pos


def _parse_flow_node(text: str, pos: int, line_no: int, *, stop_chars: str = "") -> tuple[Any, int]:
    pos = _skip_ws(text, pos)
    n = len(text)
    if pos >= n:
        return None, pos
    ch = text[pos]
    if ch == '"':
        return _parse_double_quoted(text, pos, line_no)
    if ch == "'":
        return _parse_single_quoted(text, pos, line_no)
    if ch == "[":
        return _parse_flow_list(text, pos, line_no)
    if ch == "{":
        return _parse_flow_dict(text, pos, line_no)

    start = pos
    while pos < n and text[pos] not in stop_chars:
        pos += 1
    return _coerce_scalar(text[start:pos]), pos


def _parse_flow_list(text: str, pos: int, line_no: int) -> tuple[list[Any], int]:
    items: list[Any] = []
    i = _skip_ws(text, pos + 1)
    n = len(text)
    if i < n and text[i] == "]":
        return items, i + 1
    while i < n:
        val, i = _parse_flow_node(text, i, line_no, stop_chars=",]")
        items.append(val)
        i = _skip_ws(text, i)
        if i >= n:
            break
        if text[i] == ",":
            i = _skip_ws(text, i + 1)
            if i < n and text[i] == "]":
                return items, i + 1
            continue
        if text[i] == "]":
            return items, i + 1
        raise ValueError(f"Line {line_no}: expected ',' or ']' in flow list")
    raise ValueError(f"Line {line_no}: unterminated flow list")


def _parse_flow_dict(text: str, pos: int, line_no: int) -> tuple[dict[str, Any], int]:
    mapping: dict[str, Any] = {}
    i = _skip_ws(text, pos + 1)
    n = len(text)
    if i < n and text[i] == "}":
        return mapping, i + 1
    while i < n:
        key_val, i = _parse_flow_node(text, i, line_no, stop_chars=":}")
        if key_val is None:
            raise ValueError(f"Line {line_no}: empty key in flow mapping")
        i = _skip_ws(text, i)
        if i >= n or text[i] != ":":
            raise ValueError(f"Line {line_no}: expected ':' in flow mapping")
        val, i = _parse_flow_node(text, i + 1, line_no, stop_chars=",}")
        mapping[str(key_val)] = val
        i = _skip_ws(text, i)
        if i >= n:
            break
        if text[i] == ",":
            i = _skip_ws(text, i + 1)
            if i < n and text[i] == "}":
                return mapping, i + 1
            continue
        if text[i] == "}":
            return mapping, i + 1
        raise ValueError(f"Line {line_no}: expected ',' or '}}' in flow mapping")
    raise ValueError(f"Line {line_no}: unterminated flow mapping")


def _parse_inline_value(text: str, line_no: int) -> Any:
    val, end = _parse_flow_node(text, 0, line_no, stop_chars="")
    end = _skip_ws(text, end)
    if end < len(text):
        raise ValueError(f"Line {line_no}: unexpected trailing content: {text[end:]!r}")
    return val


def _split_mapping_entry(content: str, line_no: int) -> tuple[str, str] | None:
    """Splits `key: value` on the first unquoted `:` followed by whitespace or EOL."""
    n = len(content)
    if not content:
        return None
    if content[0] in ('"', "'"):
        if content[0] == '"':
            key, idx = _parse_double_quoted(content, 0, line_no)
        else:
            key, idx = _parse_single_quoted(content, 0, line_no)
        idx = _skip_ws(content, idx)
        if idx < n and content[idx] == ":" and (idx + 1 == n or content[idx + 1] in (" ", "\t")):
            return key, content[idx + 1 :].lstrip()
        return None
    if content[0] in ("[", "{"):
        return None

    in_single = False
    in_double = False
    escaped = False
    i = 0
    while i < n:
        ch = content[i]
        if in_double:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
        elif in_single:
            if ch == "'":
                if i + 1 < n and content[i + 1] == "'":
                    i += 1
                else:
                    in_single = False
        else:
            if ch == '"':
                in_double = True
            elif ch == "'":
                in_single = True
            elif ch == ":" and (i + 1 == n or content[i + 1] in (" ", "\t")):
                key = content[:i].strip()
                if not key:
                    raise ValueError(f"Line {line_no}: empty mapping key")
                return key, content[i + 1 :].lstrip()
        i += 1
    return None


def _is_seq_line(content: str) -> bool:
    return content == "-" or content.startswith("- ") or content.startswith("-\t")


def _parse_block_sequence(
    lines: list[tuple[int, str, int]], idx: int, base_indent: int
) -> tuple[list[Any], int]:
    items: list[Any] = []
    n = len(lines)
    while idx < n:
        indent, content, line_no = lines[idx]
        if indent < base_indent:
            break
        if indent > base_indent:
            raise ValueError(f"Line {line_no}: unexpected indentation in list")
        if not _is_seq_line(content):
            break

        rest_raw = content[1:]
        rest_stripped = rest_raw.lstrip(" ")
        if "\t" in rest_raw[: len(rest_raw) - len(rest_stripped)]:
            raise ValueError(f"Line {line_no}: tabs are not allowed for YAML indentation")
        if not rest_stripped:
            idx += 1
            if idx < n and lines[idx][0] > base_indent:
                val, idx = _parse_block(lines, idx, lines[idx][0])
                items.append(val)
            else:
                items.append(None)
            continue

        # Inline mapping item: `- key: value`
        entry = _split_mapping_entry(rest_stripped, line_no)
        if entry is not None:
            entry_indent = indent + 1 + (len(rest_raw) - len(rest_stripped))
            synth = [(entry_indent, rest_stripped, line_no)]
            sub_idx = idx + 1
            item_map, _ = _parse_block_mapping(synth, 0, entry_indent)
            if sub_idx < n and lines[sub_idx][0] >= entry_indent:
                if lines[sub_idx][0] > entry_indent:
                    # Value for the first key if its inline value was empty
                    first_key = next(iter(item_map))
                    if item_map[first_key] is None and not entry[1]:
                        nested_val, sub_idx = _parse_block(lines, sub_idx, lines[sub_idx][0])
                        item_map[first_key] = nested_val
                    else:
                        raise ValueError(f"Line {lines[sub_idx][2]}: unexpected indentation in list mapping")
                if sub_idx < n and lines[sub_idx][0] == entry_indent and not _is_seq_line(lines[sub_idx][1]):
                    more_map, sub_idx = _parse_block_mapping(lines, sub_idx, entry_indent)
                    item_map.update(more_map)
            items.append(item_map)
            idx = sub_idx
            continue

        items.append(_parse_inline_value(rest_stripped, line_no))
        idx += 1
    return items, idx


def _parse_block_mapping(
    lines: list[tuple[int, str, int]], idx: int, base_indent: int
) -> tuple[dict[str, Any], int]:
    mapping: dict[str, Any] = {}
    n = len(lines)
    while idx < n:
        indent, content, line_no = lines[idx]
        if indent < base_indent:
            break
        if indent > base_indent:
            raise ValueError(f"Line {line_no}: unexpected indentation in mapping")
        if _is_seq_line(content):
            break
        entry = _split_mapping_entry(content, line_no)
        if entry is None:
            raise ValueError(f"Line {line_no}: expected 'key: value' mapping entry, got {content!r}")
        key, val_str = entry
        idx += 1
        if val_str:
            mapping[key] = _parse_inline_value(val_str, line_no)
        elif idx < n and (lines[idx][0] > base_indent or (lines[idx][0] == base_indent and _is_seq_line(lines[idx][1]))):
            next_val, idx = _parse_block(lines, idx, lines[idx][0])
            mapping[key] = next_val
        else:
            mapping[key] = None
    return mapping, idx


def _parse_block(lines: list[tuple[int, str, int]], idx: int, base_indent: int) -> tuple[Any, int]:
    _indent, content, _line_no = lines[idx]
    if _is_seq_line(content):
        return _parse_block_sequence(lines, idx, base_indent)
    return _parse_block_mapping(lines, idx, base_indent)


def _fallback_parse_yaml(text: str) -> dict[str, Any]:
    stripped = text.strip()
    if not stripped:
        raise ValueError("Policy pack YAML is empty; expected a mapping")

    # JSON is a strict subset of YAML 1.2
    if stripped[0] in ("{", "["):
        try:
            loaded = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON/YAML syntax: {exc}") from exc
        if not isinstance(loaded, dict):
            raise ValueError("Policy pack root must be a mapping")
        return loaded

    logical: list[tuple[int, str, int]] = []
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        no_comment = _strip_yaml_comment(raw_line, line_no)
        if not no_comment.strip():
            continue
        leading = len(no_comment) - len(no_comment.lstrip(" "))
        if no_comment[:leading] != " " * leading or "\t" in no_comment[: len(no_comment) - len(no_comment.lstrip(" \t"))]:
            raise ValueError(f"Line {line_no}: tabs are not allowed for indentation")
        content = no_comment[leading:]
        if content in ("---", "..."):
            continue
        logical.append((leading, content, line_no))

    if not logical:
        raise ValueError("Policy pack YAML is empty; expected a mapping")

    base_indent = logical[0][0]
    if _is_seq_line(logical[0][1]):
        raise ValueError("Policy pack root must be a mapping, not a list")
    result, next_idx = _parse_block(logical, 0, base_indent)
    if next_idx < len(logical):
        raise ValueError(f"Line {logical[next_idx][2]}: unexpected trailing content or bad indentation")
    if not isinstance(result, dict):
        raise ValueError("Policy pack root must be a mapping")
    return result


def _load_yaml_text(text: str) -> dict[str, Any]:
    """Loads YAML text as a mapping, using PyYAML when available or a zero-dep fallback."""
    try:
        import yaml  # type: ignore[import-not-found]
    except ImportError:
        return _fallback_parse_yaml(text)

    try:
        data = yaml.safe_load(text)
    except Exception as exc:
        raise ValueError(f"Invalid YAML syntax: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("Policy pack root must be a mapping")
    return data


# ---------------------------------------------------------------------------
# Policy pack loading & normalization
# ---------------------------------------------------------------------------


def _normalize_string_list(val: Any, field_name: str) -> tuple[str, ...]:
    if val is None:
        return ()
    if isinstance(val, (list, tuple)):
        out: list[str] = []
        for item in val:
            if not isinstance(item, str):
                raise ValueError(f"{field_name} entries must be strings, got {type(item).__name__}")
            s = item.strip()
            if s:
                out.append(s)
        return tuple(out)
    raise ValueError(f"{field_name} must be a list of strings")


def _normalize_scoped_policies(raw: Any, section_name: str) -> dict[str, dict[str, Any]]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ValueError(f"'{section_name}' section must be a mapping")
    out: dict[str, dict[str, Any]] = {}
    for k, v in raw.items():
        key = str(k).strip()
        if not key:
            raise ValueError(f"'{section_name}' contains an empty key")
        if not isinstance(v, dict):
            raise ValueError(f"'{section_name}.{key}' must be a mapping")
        out[key] = copy.deepcopy(v)
    return out


def _extract_firewall_section(section: dict[str, Any]) -> dict[str, Any]:
    fw_raw = section.get("firewall")
    if fw_raw is None:
        fw_dict: dict[str, Any] = {}
    elif isinstance(fw_raw, dict):
        fw_dict = copy.deepcopy(fw_raw)
    else:
        raise ValueError("'firewall' section must be a mapping")

    out: dict[str, Any] = {}
    if "read_only_mode" in section:
        out["read_only_mode"] = section["read_only_mode"]
    if "read_only_mode" in fw_dict:
        out["read_only_mode"] = fw_dict["read_only_mode"]

    for key in ("tool_allowlist", "tool_denylist"):
        if key in section:
            out[key] = section[key]
        if key in fw_dict:
            out[key] = fw_dict[key]

    sev_overrides: dict[str, Any] = {}
    if "severity_overrides" in section:
        if not isinstance(section["severity_overrides"], dict):
            raise ValueError("'severity_overrides' must be a mapping")
        sev_overrides.update(section["severity_overrides"])
    if "severity_overrides" in fw_dict:
        if not isinstance(fw_dict["severity_overrides"], dict):
            raise ValueError("'firewall.severity_overrides' must be a mapping")
        sev_overrides.update(fw_dict["severity_overrides"])
    if sev_overrides:
        out["severity_overrides"] = sev_overrides

    rules: list[Any] = []
    for src, label in ((section, "top-level"), (fw_dict, "firewall")):
        for rkey in ("rules", "custom_rules"):
            if rkey in src and src[rkey] is not None:
                if not isinstance(src[rkey], list):
                    raise ValueError(f"'{label}.{rkey}' must be a list")
                rules.extend(src[rkey])
    if rules:
        out["rules"] = rules
    return out


def _compile_rules(raw_rules: list[Any]) -> tuple[CustomFirewallRule, ...]:
    compiled: list[CustomFirewallRule] = []
    for idx, raw in enumerate(raw_rules):
        if not isinstance(raw, dict):
            raise ValueError(f"Rule #{idx} must be a mapping")
        name = str(raw.get("name") or "").strip()
        if not name:
            raise ValueError(f"Rule #{idx} is missing a non-empty 'name'")
        raw_pattern = raw.get("pattern")
        if not isinstance(raw_pattern, str) or not raw_pattern:
            raise ValueError(f"Rule '{name}' is missing a non-empty string 'pattern'")
        severity = str(raw.get("severity") or "high").strip().lower()
        action = str(raw.get("action") or "block").strip().lower()
        if action not in VALID_ACTIONS:
            raise ValueError(
                f"Rule '{name}' has invalid action '{action}' (expected one of {sorted(VALID_ACTIONS)})"
            )
        tools_val = raw.get("tools")
        if isinstance(tools_val, str):
            tools = (tools_val.strip(),) if tools_val.strip() else ()
        else:
            tools = _normalize_string_list(tools_val, f"rule.{name}.tools")
        case_insensitive = raw.get("case_insensitive", True)
        if not isinstance(case_insensitive, bool):
            raise ValueError(f"Rule '{name}' 'case_insensitive' must be a boolean")
        flags = re.IGNORECASE if case_insensitive else 0
        try:
            pattern = re.compile(raw_pattern, flags)
        except re.error as exc:
            raise ValueError(f"Rule '{name}' has invalid regex '{raw_pattern}': {exc}") from exc
        compiled.append(
            CustomFirewallRule(
                name=name,
                pattern=pattern,
                raw_pattern=raw_pattern,
                severity=severity,
                action=action,
                tools=tools,
            )
        )
    return tuple(compiled)


def load_policy_pack(path: Path | str, profile: str | None = None) -> PolicyPack:
    """Loads, merges profile overrides, validates, and hashes a YAML/JSON policy pack."""
    pack_path = Path(path)
    text = pack_path.read_text(encoding="utf-8")
    data = _load_yaml_text(text)

    profiles_raw = data.get("profiles")
    if profiles_raw is not None and not isinstance(profiles_raw, dict):
        raise ValueError("'profiles' must be a mapping")
    profiles: dict[str, Any] = profiles_raw or {}

    if profile is not None and str(profile).strip():
        active_profile = str(profile).strip()
        if active_profile not in profiles:
            raise ValueError(
                f"Profile '{active_profile}' not found in policy pack (available: {sorted(profiles)})"
            )
    elif data.get("profile"):
        active_profile = str(data["profile"]).strip()
        if profiles and active_profile not in profiles:
            raise ValueError(
                f"Default profile '{active_profile}' not found in policy pack (available: {sorted(profiles)})"
            )
    else:
        active_profile = ""

    base_policy_raw = data.get("policy")
    if base_policy_raw is not None and not isinstance(base_policy_raw, dict):
        raise ValueError("'policy' section must be a mapping")
    policy_overrides: dict[str, Any] = copy.deepcopy(base_policy_raw or {})
    merged_fw = _extract_firewall_section(data)
    read_only_mode = bool(merged_fw.get("read_only_mode", False)) or bool(
        policy_overrides.get("read_only_mode", False)
    )

    if active_profile and active_profile in profiles:
        prof_section = profiles[active_profile]
        if not isinstance(prof_section, dict):
            raise ValueError(f"Profile '{active_profile}' must be a mapping")
        prof_policy_raw = prof_section.get("policy")
        if prof_policy_raw is not None and not isinstance(prof_policy_raw, dict):
            raise ValueError(f"Profile '{active_profile}.policy' must be a mapping")
        if prof_policy_raw:
            policy_overrides.update(copy.deepcopy(prof_policy_raw))
        prof_fw = _extract_firewall_section(prof_section)
        if "read_only_mode" in prof_fw:
            read_only_mode = bool(prof_fw["read_only_mode"])
        elif prof_policy_raw and "read_only_mode" in prof_policy_raw:
            read_only_mode = bool(prof_policy_raw["read_only_mode"])
        for key in ("read_only_mode", "tool_allowlist", "tool_denylist"):
            if key in prof_fw:
                merged_fw[key] = prof_fw[key]
        if "severity_overrides" in prof_fw:
            base_sev = dict(merged_fw.get("severity_overrides") or {})
            base_sev.update(prof_fw["severity_overrides"])
            merged_fw["severity_overrides"] = base_sev
        if "rules" in prof_fw:
            by_name: dict[str, Any] = {}
            ordered_names: list[str] = []
            for rule in list(merged_fw.get("rules") or []) + list(prof_fw["rules"]):
                rname = rule.get("name") if isinstance(rule, dict) else None
                if isinstance(rname, str) and rname.strip():
                    key_name = rname.strip()
                    if key_name not in by_name:
                        ordered_names.append(key_name)
                    by_name[key_name] = rule
                else:
                    # Preserve invalid entries so _compile_rules raises a clear error
                    ordered_names.append(f"__invalid_{len(ordered_names)}")
                    by_name[ordered_names[-1]] = rule
            merged_fw["rules"] = [by_name[n] for n in ordered_names]

    if "read_only_mode" in policy_overrides:
        policy_overrides["read_only_mode"] = read_only_mode
    allowlist = _normalize_string_list(merged_fw.get("tool_allowlist"), "tool_allowlist")
    denylist = _normalize_string_list(merged_fw.get("tool_denylist"), "tool_denylist")

    severity_overrides: dict[str, str] = {}
    for k, v in (merged_fw.get("severity_overrides") or {}).items():
        action = str(v).strip().lower()
        if action not in VALID_ACTIONS:
            raise ValueError(
                f"Invalid severity/rule override action '{action}' for '{k}' "
                f"(expected one of {sorted(VALID_ACTIONS)})"
            )
        severity_overrides[str(k).strip()] = action

    custom_rules = _compile_rules(list(merged_fw.get("rules") or []))
    team_policies = _normalize_scoped_policies(data.get("teams"), "teams")
    role_policies = _normalize_scoped_policies(data.get("roles"), "roles")

    canonical_obj: dict[str, Any] = {
        "profile": active_profile,
        "policy_overrides": policy_overrides,
        "read_only_mode": read_only_mode,
        "firewall_tool_allowlist": list(allowlist),
        "firewall_tool_denylist": list(denylist),
        "severity_overrides": severity_overrides,
        "custom_rules": [
            {
                "name": r.name,
                "pattern": r.raw_pattern,
                "severity": r.severity,
                "action": r.action,
                "tools": list(r.tools),
                "case_insensitive": bool(r.pattern.flags & re.IGNORECASE),
            }
            for r in custom_rules
        ],
    }
    if team_policies:
        canonical_obj["team_policies"] = team_policies
    if role_policies:
        canonical_obj["role_policies"] = role_policies
    canonical_hash = hashlib.sha256(
        json.dumps(canonical_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()[:24]

    return PolicyPack(
        source_path=str(pack_path),
        profile=active_profile,
        policy_overrides=policy_overrides,
        read_only_mode=read_only_mode,
        firewall_tool_allowlist=allowlist,
        firewall_tool_denylist=denylist,
        severity_overrides=severity_overrides,
        custom_rules=custom_rules,
        canonical_hash=canonical_hash,
        team_policies=team_policies,
        role_policies=role_policies,
    )


def load_policy_pack_profile(pack_path: Path | str, profile: str) -> PolicyPack:
    """Loads a named environment profile from a YAML/JSON policy pack."""
    name = str(profile or "").strip()
    if not name:
        raise ValueError("Profile name must be a non-empty string")
    return load_policy_pack(pack_path, profile=name)


def extract_mcp_tool_annotations(payload: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Extracts MCP-style tool annotations across Anthropic, OpenAI Chat, and Responses schemas."""
    if not isinstance(payload, dict):
        return {}
    tools = payload.get("tools")
    if not isinstance(tools, list):
        return {}

    annotations_by_tool: dict[str, dict[str, Any]] = {}
    seen_names: set[str] = set()
    for tool in tools:
        if not isinstance(tool, dict):
            continue
        fn = tool.get("function")
        fn_dict = fn if isinstance(fn, dict) else None
        raw_name = fn_dict.get("name") if fn_dict is not None and fn_dict.get("name") else tool.get("name")
        name = str(raw_name or "").strip()
        if not name or name in seen_names:
            continue
        seen_names.add(name)

        ann: dict[str, Any] = {}
        if isinstance(tool.get("annotations"), dict):
            ann.update(tool["annotations"])
        if fn_dict is not None and isinstance(fn_dict.get("annotations"), dict):
            ann.update(fn_dict["annotations"])
        for hint_key in _ANNOTATION_HINT_KEYS:
            if hint_key in tool and hint_key not in ann:
                ann[hint_key] = tool[hint_key]
            if fn_dict is not None and hint_key in fn_dict and hint_key not in ann:
                ann[hint_key] = fn_dict[hint_key]
        if ann:
            annotations_by_tool[name] = ann
    return annotations_by_tool
