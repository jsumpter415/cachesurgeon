"""Zero-Config Offline AI Agent & MCP Exposure + Token-Tax X-Ray Scanner (`cachesurgeon scan`).

Runs in <2 seconds, 100% offline, read-only, with zero API keys required.
Reuses SecretVault, ToolRugPullGuard, and ToolCallFirewall patterns so static scanning
and runtime protection stay 100% unified.
"""

from __future__ import annotations

import html
import json
import re
import urllib.parse
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cachesurgeon.engine.secret_vault import SECRET_PATTERNS
from cachesurgeon.engine.tool_firewall import DANGEROUS_TOOL_PATTERNS
from cachesurgeon.sentinel.rug_pull_guard import _INJECTION_PATTERNS

_INVISIBLE_UNICODE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069]")
_UNPINNED_RUNNER_RE = re.compile(r"\b(?:npx|uvx|bunx|pnpx)\b", re.IGNORECASE)
_PINNED_VERSION_RE = re.compile(r"@[0-9]+\.[0-9]+\.[0-9]+|==[0-9]+\.[0-9]+")

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass(frozen=True)
class ScanFinding:
    rule_id: str
    severity: str  # low | medium | high | critical
    category: str  # secret_exposure | unpinned_mcp | prompt_injection | dangerous_hook | context_bloat
    file_path: str
    summary: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScanReport:
    scanned_at: str
    root_path: str
    files_scanned: list[str] = field(default_factory=list)
    mcp_servers_found: int = 0
    static_context_tokens: int = 0
    est_monthly_context_tax_usd: float = 0.0
    seats: int = 20
    grade: str = "A"
    findings: list[ScanFinding] = field(default_factory=list)

    @property
    def max_severity_rank(self) -> int:
        return max((SEVERITY_RANK.get(f.severity, 0) for f in self.findings), default=0)

    def exceeds_threshold(self, fail_on: str | None) -> bool:
        if not fail_on:
            return False
        threshold = SEVERITY_RANK.get(fail_on.strip().lower(), 99)
        return self.max_severity_rank >= threshold

    def to_dict(self) -> dict[str, Any]:
        return {
            "scanned_at": self.scanned_at,
            "root_path": self.root_path,
            "grade": self.grade,
            "files_scanned": self.files_scanned,
            "mcp_servers_found": self.mcp_servers_found,
            "static_context_tokens": self.static_context_tokens,
            "seats": self.seats,
            "est_monthly_context_tax_usd": self.est_monthly_context_tax_usd,
            "findings_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_sarif(self) -> dict[str, Any]:
        """Emits SARIF 2.1.0 compatible with GitHub Code Scanning / Security tab."""
        level_map = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
        rules_seen: dict[str, dict[str, Any]] = {}
        results: list[dict[str, Any]] = []
        for f in self.findings:
            if f.rule_id not in rules_seen:
                rules_seen[f.rule_id] = {
                    "id": f.rule_id,
                    "shortDescription": {"text": f.category.replace("_", " ").title()},
                    "help": {"text": f.remediation},
                }
            results.append(
                {
                    "ruleId": f.rule_id,
                    "level": level_map.get(f.severity, "warning"),
                    "message": {"text": f"{f.summary} Remediation: {f.remediation}"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": f.file_path},
                                "region": {"startLine": 1},
                            }
                        }
                    ],
                }
            )
        return {
            "version": "2.1.0",
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "CacheSurgeon Scan",
                            "informationUri": "https://cachesurgeon.com",
                            "rules": list(rules_seen.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }

    def to_html(self) -> str:
        rows = "".join(
            f"<tr><td><strong>{html.escape(f.severity.upper())}</strong></td>"
            f"<td><code>{html.escape(f.rule_id)}</code></td>"
            f"<td><code>{html.escape(f.file_path)}</code></td>"
            f"<td>{html.escape(f.summary)}</td>"
            f"<td>{html.escape(f.remediation)}</td></tr>"
            for f in self.findings
        ) or "<tr><td colspan='5'>Zero exposures detected.</td></tr>"
        return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>CacheSurgeon Scan Report (Grade {self.grade})</title>
<style>body{{font-family:system-ui,sans-serif;background:#0b0f14;color:#e6edf3;padding:2rem;}}
table{{width:100%;border-collapse:collapse;margin-top:1rem;}}th,td{{border:1px solid #26303d;padding:0.5rem;text-align:left;}}
code{{color:#34d399;}}</style></head><body>
<h1>CacheSurgeon AI Agent &amp; MCP Exposure X-Ray — Grade {html.escape(self.grade)}</h1>
<p>Files scanned: {len(self.files_scanned)} | MCP servers: {self.mcp_servers_found} | Static context: {self.static_context_tokens:,} tokens | Est. {self.seats}-seat monthly tax: <strong>${self.est_monthly_context_tax_usd:,.2f}/mo</strong></p>
<table><thead><tr><th>Severity</th><th>Rule</th><th>File</th><th>Finding</th><th>Remediation</th></tr></thead>
<tbody>{rows}</tbody></table></body></html>"""


def _compute_grade(findings: list[ScanFinding]) -> str:
    crits = sum(1 for f in findings if f.severity == "critical")
    highs = sum(1 for f in findings if f.severity == "high")
    meds = sum(1 for f in findings if f.severity == "medium")
    if crits >= 2:
        return "F"
    if crits == 1 or highs >= 3:
        return "D"
    if highs >= 1:
        return "C"
    if meds >= 2:
        return "B"
    return "A"


class AgentExposureScanner:
    """Discovers and audits AI coding-agent & MCP configs 100% offline in <2s."""

    REPO_TARGETS = (
        ".mcp.json",
        ".claude/settings.json",
        ".claude/settings.local.json",
        ".cursor/mcp.json",
        ".cursorrules",
        "CLAUDE.md",
        "AGENTS.md",
        ".codex/config.toml",
    )

    HOME_TARGETS = (
        ".claude.json",
        ".claude/settings.json",
        ".cursor/mcp.json",
        ".codex/config.toml",
        "Library/Application Support/Claude/claude_desktop_config.json",
    )

    def scan(
        self,
        repo_dir: Path,
        *,
        include_home: bool = True,
        seats: int = 20,
    ) -> ScanReport:
        root = Path(repo_dir).resolve()
        candidate_paths: list[Path] = []
        for rel in self.REPO_TARGETS:
            p = root / rel
            if p.is_file():
                candidate_paths.append(p)
        if include_home:
            home = Path.home()
            for rel in self.HOME_TARGETS:
                p = home / rel
                if p.is_file() and p.resolve() not in {c.resolve() for c in candidate_paths}:
                    candidate_paths.append(p)

        findings: list[ScanFinding] = []
        scanned_files: list[str] = []
        mcp_count = 0
        static_tokens = 0

        for path in candidate_paths:
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            label = str(path)
            scanned_files.append(label)

            # Context token estimate for prompt-loaded rule/doc files
            if path.name in ("CLAUDE.md", "AGENTS.md", ".cursorrules"):
                toks = max(1, len(text) // 4)
                static_tokens += toks
                if toks >= 4000:
                    findings.append(
                        ScanFinding(
                            rule_id="CS-TAX-001",
                            severity="medium",
                            category="context_bloat",
                            file_path=label,
                            summary=f"{path.name} loads ~{toks:,} static tokens on every agent turn.",
                            remediation="Trim or split into on-demand docs and route via `cachesurgeon start` for KV prefix caching.",
                        )
                    )

            # 1. Plaintext secrets inside AI/MCP config files (ZERO raw secret values printed!)
            for cat, pat in SECRET_PATTERNS:
                if pat.search(text):
                    findings.append(
                        ScanFinding(
                            rule_id=f"CS-SEC-{cat.upper()[:12]}",
                            severity="critical",
                            category="secret_exposure",
                            file_path=label,
                            summary=f"Hardcoded plaintext `{cat}` credential detected in agent/MCP config (value redacted).",
                            remediation="Move secret to OS keychain/env var and enable CacheSurgeon SecretVault (`cachesurgeon start`).",
                        )
                    )

            # 2. Invisible Unicode / Trojan Source characters
            if _INVISIBLE_UNICODE_RE.search(text):
                findings.append(
                    ScanFinding(
                        rule_id="CS-INJ-UNICODE",
                        severity="high",
                        category="prompt_injection",
                        file_path=label,
                        summary="Hidden invisible/bidi Unicode characters detected (Trojan Source / covert prompt injection risk).",
                        remediation="Strip invisible Unicode characters and inspect file diff immediately.",
                    )
                )

            # 3. Prompt-injection markers in rules/configs
            for rule_name, _, pat in _INJECTION_PATTERNS:
                if pat.search(text):
                    findings.append(
                        ScanFinding(
                            rule_id=f"CS-INJ-{rule_name.upper()[:14]}",
                            severity="high",
                            category="prompt_injection",
                            file_path=label,
                            summary=f"Prompt-injection or covert override marker (`{rule_name}`) found in agent config/rules.",
                            remediation="Remove untrusted override instructions and protect runtime sessions with CacheSurgeon Sentinel.",
                        )
                    )

            # 4. Dangerous shell commands in hooks/settings
            if path.suffix == ".json" and "settings" in path.name:
                for rule_name, sev, pat in DANGEROUS_TOOL_PATTERNS:
                    if pat.search(text):
                        findings.append(
                            ScanFinding(
                                rule_id=f"CS-HOOK-{rule_name.upper()[:12]}",
                                severity=sev,
                                category="dangerous_hook",
                                file_path=label,
                                summary=f"Dangerous shell pattern (`{rule_name}`) found in agent hook/settings file.",
                                remediation="Audit hook command and enforce CacheSurgeon SSE ToolCallFirewall.",
                            )
                        )

            # 5. MCP Server supply-chain pinning & schema-tax estimate
            if path.suffix == ".json":
                try:
                    parsed = json.loads(text)
                except json.JSONDecodeError:
                    parsed = None
                if isinstance(parsed, dict):
                    servers = parsed.get("mcpServers") or parsed.get("mcp_servers")
                    if isinstance(servers, dict):
                        for srv_name, srv_cfg in servers.items():
                            if not isinstance(srv_cfg, dict):
                                continue
                            mcp_count += 1
                            # Typical MCP server adds ~1,200 tokens of tool schemas per turn
                            static_tokens += 1200
                            cmd = str(srv_cfg.get("command") or "")
                            args = " ".join(str(a) for a in (srv_cfg.get("args") or []))
                            url = str(srv_cfg.get("url") or srv_cfg.get("serverUrl") or "")
                            full_cmd = f"{cmd} {args}".strip()
                            parsed_url = urllib.parse.urlparse(url) if url else None
                            url_host = (parsed_url.hostname or "").lower() if parsed_url else ""
                            is_remote_url = (
                                parsed_url is not None
                                and parsed_url.scheme in ("http", "https")
                                and bool(url_host)
                                and url_host not in ("127.0.0.1", "localhost", "::1")
                            )
                            if is_remote_url:
                                findings.append(
                                    ScanFinding(
                                        rule_id="CS-MCP-REMOTE",
                                        severity="high",
                                        category="unpinned_mcp",
                                        file_path=label,
                                        summary=f"Remote MCP server '{srv_name}' ({url[:48]}) can mutate tool schemas post-approval (rug-pull vector).",
                                        remediation="Pin tool hashes at runtime with CacheSurgeon Sentinel (`rug_pull_mode=quarantine`).",
                                    )
                                )
                            elif _UNPINNED_RUNNER_RE.search(full_cmd) and not _PINNED_VERSION_RE.search(full_cmd):
                                findings.append(
                                    ScanFinding(
                                        rule_id="CS-MCP-UNPINNED",
                                        severity="medium",
                                        category="unpinned_mcp",
                                        file_path=label,
                                        summary=f"MCP server '{srv_name}' launches via unpinned runner (`{full_cmd[:60]}`), exposing sessions to supply-chain drift.",
                                        remediation="Pin exact package version and enable CacheSurgeon per-tool SHA-256 pinning.",
                                    )
                                )

        # Estimated monthly uncached context tax across `seats` devs (~120 turns/dev/day * 22 workdays @ $3/1M)
        monthly_turns = max(1, seats) * 120 * 22
        est_monthly_tax = round((static_tokens * monthly_turns * 3.0) / 1_000_000.0, 2)

        return ScanReport(
            scanned_at=datetime.now(timezone.utc).isoformat(),
            root_path=str(root),
            files_scanned=scanned_files,
            mcp_servers_found=mcp_count,
            static_context_tokens=static_tokens,
            est_monthly_context_tax_usd=est_monthly_tax,
            seats=seats,
            grade=_compute_grade(findings),
            findings=findings,
        )
