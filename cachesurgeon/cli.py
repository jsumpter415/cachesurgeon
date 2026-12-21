"""Command-line interface for CacheSurgeon (`start`, `receipt`, `license`, `demo`)."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sqlite3
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import uvicorn
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from cachesurgeon import __version__
from cachesurgeon.config import CacheSurgeonSettings, detect_legacy_data_dir
from cachesurgeon.licensing import generate_keypair, issue_license_key, verify_license_key
from cachesurgeon.proxy.server import CacheSurgeonRuntime, create_app
from cachesurgeon.receipts import render_executive_receipt_html
from cachesurgeon.sentinel.verifier import SentinelVerifier
from cachesurgeon.storage import TelemetryLedger

console = Console()
err_console = Console(stderr=True, soft_wrap=True)


def _has_existing_state(data_dir: Path) -> bool:
    try:
        if not data_dir.is_dir():
            return False
        return (data_dir / "cachesurgeon.db").exists() or (data_dir / "sentinel_node.key").exists()
    except OSError:
        return True


def _print_storage_error(data_dir: Path, exc: Exception, *, explicit_override: bool = False) -> int:
    legacy_dir = detect_legacy_data_dir()
    is_legacy = (not explicit_override and legacy_dir is not None and legacy_dir == data_dir) or _has_existing_state(data_dir)
    if is_legacy:
        err_console.print(
            f"[bold red]Error:[/bold red] Existing CacheSurgeon ledger or Sentinel key at "
            f"[cyan]{data_dir}[/cyan] cannot be opened safely ({exc}).\n"
            f"Refusing to start an empty replacement ledger or mint a new Sentinel signing key.\n"
            f"Copy [cyan]{data_dir / 'cachesurgeon.db'}[/cyan] (plus any -wal/-shm files) and "
            f"[cyan]{data_dir / 'sentinel_node.key'}[/cyan] together into a writable directory, "
            f"then set [bold]CACHESURGEON_DATA_DIR=<writable-dir>[/bold] or pass "
            f"[bold]--data-dir <writable-dir>[/bold]."
        )
        return 1

    err_console.print(
        f"[bold red]Error:[/bold red] Cannot initialize CacheSurgeon storage at "
        f"[cyan]{data_dir}[/cyan] (database [cyan]{data_dir / 'cachesurgeon.db'}[/cyan]): {exc}.\n"
        f"Set [bold]CACHESURGEON_DATA_DIR=<writable-dir>[/bold] or pass "
        f"[bold]--data-dir <writable-dir>[/bold]."
    )
    return 1


def _init_runtime(settings: CacheSurgeonSettings) -> CacheSurgeonRuntime:
    return CacheSurgeonRuntime(settings)


class _GatewayServer(uvicorn.Server):
    """Uvicorn server that prints the listening banner only after socket bind & startup succeed."""

    def __init__(
        self,
        config: uvicorn.Config,
        *,
        host: str,
        port: int,
        data_dir: Path,
    ) -> None:
        super().__init__(config)
        self._display_host = host
        self._display_port = port
        self._data_dir = data_dir

    async def startup(self, sockets: Sequence[Any] | None = None) -> None:
        await super().startup(sockets=sockets)
        if not self.started:
            return
        bound_port = self._display_port
        servers = getattr(self, "servers", None) or []
        if servers:
            bound_sockets = getattr(servers[0], "sockets", None) or []
            if bound_sockets:
                try:
                    bound_port = int(bound_sockets[0].getsockname()[1])
                except (OSError, IndexError, TypeError, ValueError):
                    pass
        console.print(
            Panel(
                f"[bold cyan]CacheSurgeon v{__version__}[/bold cyan] listening on "
                f"[bold white]http://{self._display_host}:{bound_port}[/bold white]\n"
                f"OpenAI Chat Completions and Responses: [green]http://{self._display_host}:{bound_port}/v1[/green]\n"
                f"Anthropic Messages and token counting: [green]http://{self._display_host}:{bound_port}[/green]\n"
                f'Local Ollama (OpenAI client, model="ollama:<tag>"): [green]http://{self._display_host}:{bound_port}/v1[/green]\n'
                f"Ledger directory: [dim]{self._data_dir}[/dim]",
                title="CACHESURGEON GATEWAY",
                border_style="yellow",
            )
        )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cachesurgeon",
        description="CacheSurgeon — Active AI Agent Prefix-Cache Surgeon, Secret Vault & Circuit Breaker.",
    )
    parser.add_argument("--data-dir", type=Path, default=None, help="SQLite ledger directory.")
    sub = parser.add_subparsers(dest="command")

    bench_p = sub.add_parser("bench", help="Compare direct and gateway Anthropic cache usage, cost and streaming latency.",
                                  description="Run paired synthetic catalog lookups. Live Anthropic calls incur API charges.")
    bench_p.add_argument("--model", default="claude-sonnet-4-6")
    bench_p.add_argument("--pairs", type=int, default=4, help="Matched pairs including cold start (2–30).")
    bench_p.add_argument("--workload", choices=("stable", "timestamp"), default="timestamp")
    bench_p.add_argument("--max-cost-increase-pct", type=float, help="Exit 2 if gateway cost per task exceeds direct by this percentage.")
    bench_p.add_argument("--json", action="store_true", help="Include every measured sample as JSON.")

    start_p = sub.add_parser("start", help="Launch the proxy gateway and Power-Grid Cockpit UI.")
    start_p.add_argument("--data-dir", dest="sub_data_dir", type=Path, default=None, help="SQLite ledger directory.")
    start_p.add_argument("--host", default="127.0.0.1")
    start_p.add_argument("--port", type=int, default=8787)

    receipt_p = sub.add_parser("receipt", help="Export the printable Executive ROI & Security Receipt.")
    receipt_p.add_argument("--data-dir", dest="sub_data_dir", type=Path, default=None, help="SQLite ledger directory.")
    receipt_p.add_argument("--out", type=Path, default=Path("cachesurgeon-receipt.html"))
    receipt_p.add_argument("--live-only", action="store_true", help="Exclude simulated demo traffic from the receipt.")

    demo_p = sub.add_parser("demo", help="Run a 5-turn runaway-agent + secret-leak simulation into the ledger.")
    demo_p.add_argument("--data-dir", dest="sub_data_dir", type=Path, default=None, help="SQLite ledger directory.")

    lic_p = sub.add_parser("license", help="Generate or verify offline Ed25519 customer license keys.")
    lic_sub = lic_p.add_subparsers(dest="lic_cmd")
    lic_sub.add_parser("keygen", help="Generate a new Ed25519 vendor signing keypair.")

    issue_p = lic_sub.add_parser("issue", help="Mint a signed Pro/Team/Enterprise license key.")
    issue_p.add_argument("--private-key", required=True)
    issue_p.add_argument("--tier", choices=("pro", "team", "enterprise"), default="pro")
    issue_p.add_argument("--org", required=True)
    issue_p.add_argument("--seats", type=int, default=5)
    issue_p.add_argument("--days", type=int, default=365)

    ver_p = lic_sub.add_parser("verify", help="Verify a signed CacheSurgeon license key.")
    ver_p.add_argument("--key", required=True)
    ver_p.add_argument("--public-key", default="")

    spend_p = sub.add_parser("spend", help="Reconcile legacy gateway spend locally.")
    spend_sub = spend_p.add_subparsers(dest="spend_cmd", required=True)
    pending_p = spend_sub.add_parser("pending", help="List unresolved charged request IDs as JSON.")
    pending_p.add_argument("--data-dir", dest="sub_data_dir", type=Path, default=None, help="SQLite ledger directory.")
    assign_p = spend_sub.add_parser("assign", help="Assign verified request IDs to a configured proxy key.")
    assign_p.add_argument("--data-dir", dest="sub_data_dir", type=Path, default=None, help="SQLite ledger directory.")
    assign_p.add_argument("--session", required=True, help="Legacy session label from spend pending.")
    assign_p.add_argument("--owner-key-env", required=True, help="Environment variable holding the owner's proxy key.")
    assign_p.add_argument("--request-id", type=int, required=True, nargs="+", help="One or more charged request IDs.")

    sent_p = sub.add_parser("sentinel", help="CacheSurgeon Sentinel forensics audit and deterministic verifier.")
    sent_sub = sent_p.add_subparsers(dest="sentinel_cmd")

    event_p = sent_sub.add_parser("provider-event", help="Export one signed Anthropic error or refusal observation.")
    event_p.add_argument("--data-dir", dest="sub_data_dir", type=Path, default=None, help="SQLite ledger directory.")
    event_p.add_argument("--request-id", help="Provider request ID. Defaults to the most recent observation.")

    audit_p = sent_sub.add_parser("audit", help="Print MCP Schema-Tax, Tool Pins, Attribution, and Fix Cards.")
    audit_p.add_argument("--data-dir", dest="sub_data_dir", type=Path, default=None, help="SQLite ledger directory.")
    audit_p.add_argument("--json", dest="as_json", action="store_true", help="Emit machine-readable JSON.")

    sver_p = sent_sub.add_parser("verify", help="Run the Deterministic Verifier loop and mint an Ed25519 receipt.")
    sver_p.add_argument("--data-dir", dest="sub_data_dir", type=Path, default=None, help="SQLite ledger directory.")
    sver_p.add_argument("--json", dest="as_json", action="store_true", help="Emit machine-readable JSON.")

    att_p = sent_sub.add_parser("attest", help="Export an offline-verifiable Ed25519 Governance Attestation bundle.")
    att_p.add_argument("--data-dir", dest="sub_data_dir", type=Path, default=None, help="SQLite ledger directory.")
    att_p.add_argument("--json", dest="as_json", action="store_true", help="Emit machine-readable JSON.")

    scan_p = sub.add_parser("scan", help="2-second offline AI Agent & MCP Exposure + Token-Tax X-Ray.")
    scan_p.add_argument("--path", type=Path, default=Path("."), help="Repository path to scan.")
    scan_p.add_argument("--no-home", action="store_true", help="Skip scanning user home AI/MCP configs.")
    scan_p.add_argument("--seats", type=int, default=20, help="Team seat count for monthly context-tax projection.")
    scan_p.add_argument("--json", dest="as_json", action="store_true", help="Emit machine-readable JSON.")
    scan_p.add_argument("--sarif", type=Path, default=None, help="Write SARIF 2.1.0 report to file.")
    scan_p.add_argument("--html", type=Path, default=None, help="Write standalone HTML report to file.")
    scan_p.add_argument("--fail-on", choices=["low", "medium", "high", "critical"], default=None, help="Exit 2 if any finding meets or exceeds severity.")

    bb_p = sub.add_parser("blackbox", help="Merkle Flight Recorder, Policy Time Machine, Autopilot, and Autopsy Capsules.")
    bb_sub = bb_p.add_subparsers(dest="blackbox_cmd")
    bb_sim = bb_sub.add_parser("simulate", help="Run deterministic counterfactual Policy Time Machine (<50ms, $0).")
    bb_sim.add_argument("--data-dir", dest="sub_data_dir", type=Path, default=None)
    bb_sim.add_argument("--max-session-usd", type=float, default=None)
    bb_sim.add_argument("--json", dest="as_json", action="store_true")

    bb_auto = bb_sub.add_parser("autopilot", help="Run Zero-Human Autopilot self-hardening cycle (0-FP gated).")
    bb_auto.add_argument("--data-dir", dest="sub_data_dir", type=Path, default=None)
    bb_auto.add_argument("--audit-only", action="store_true", help="Evaluate without mutating live policy.")
    bb_auto.add_argument("--json", dest="as_json", action="store_true")

    bb_aut = bb_sub.add_parser("autopsy", help="Export an Ed25519-signed Flight Recorder Autopsy Capsule for a session.")
    bb_aut.add_argument("session_id", help="Session ID to autopsy.")
    bb_aut.add_argument("--data-dir", dest="sub_data_dir", type=Path, default=None)
    bb_aut.add_argument("--html", type=Path, default=None, help="Write standalone HTML capsule to file.")
    bb_aut.add_argument("--json", dest="as_json", action="store_true")

    bb_ver = bb_sub.add_parser("verify-chain", help="Verify Merkle SHA-256 chain integrity for a recorded session.")
    bb_ver.add_argument("session_id", help="Session ID to verify.")
    bb_ver.add_argument("--data-dir", dest="sub_data_dir", type=Path, default=None)
    bb_ver.add_argument("--json", dest="as_json", action="store_true")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "bench":
        from cachesurgeon.bench import main as run_benchmark

        return run_benchmark(args)

    if args.command == "scan":
        if int(args.seats) < 1:
            parser.error("--seats must be >= 1")
        from cachesurgeon.sentinel.scanner import AgentExposureScanner

        report = AgentExposureScanner().scan(
            args.path,
            include_home=not args.no_home,
            seats=int(args.seats),
        )
        if args.sarif is not None:
            args.sarif.parent.mkdir(parents=True, exist_ok=True)
            args.sarif.write_text(json.dumps(report.to_sarif(), indent=2), encoding="utf-8")
        if args.html is not None:
            args.html.parent.mkdir(parents=True, exist_ok=True)
            args.html.write_text(report.to_html(), encoding="utf-8")
        if getattr(args, "as_json", False):
            print(json.dumps(report.to_dict(), indent=2))
        else:
            grade_style = "bold green" if report.grade in ("A", "B") else ("bold yellow" if report.grade == "C" else "bold red")
            console.print(
                Panel(
                    f"Exposure Grade: [{grade_style}]{report.grade}[/{grade_style}]  |  "
                    f"Files Scanned: {len(report.files_scanned)}  |  MCP Servers: {report.mcp_servers_found}\n"
                    f"Static Context Overhead: ~{report.static_context_tokens:,} tokens/turn  |  "
                    f"Est. {report.seats}-Seat Tax: [yellow]${report.est_monthly_context_tax_usd:,.2f}/mo[/yellow]\n"
                    f"Findings: {len(report.findings)}  |  Protect live sessions: [cyan]cachesurgeon start --port 8787[/cyan]",
                    title="CacheSurgeon Scan — Offline AI Agent & MCP X-Ray",
                    border_style="cyan",
                )
            )
            if report.findings:
                ft = Table(title="Detected Exposures (Zero Raw Secrets Printed)")
                ft.add_column("Severity", style="bold")
                ft.add_column("Rule", style="cyan")
                ft.add_column("File")
                ft.add_column("Summary")
                for f in report.findings:
                    ft.add_row(f.severity.upper(), f.rule_id, f.file_path, f.summary)
                console.print(ft)
        return 2 if report.exceeds_threshold(args.fail_on) else 0

    if args.command == "blackbox":
        from cachesurgeon.config import GuardrailPolicy
        from cachesurgeon.sentinel.blackbox import (
            BlackBoxAutopilot,
            FlightRecorder,
            PolicyTimeMachine,
            export_autopsy_capsule,
        )

        effective_data_dir = getattr(args, "sub_data_dir", None) or args.data_dir
        explicit_override = bool(effective_data_dir or os.environ.get("CACHESURGEON_DATA_DIR", "").strip())
        settings_kwargs = {"data_dir": effective_data_dir.resolve()} if effective_data_dir else {}
        settings = CacheSurgeonSettings(**settings_kwargs)
        try:
            runtime = _init_runtime(settings)
        except (OSError, sqlite3.Error, ValueError) as exc:
            return _print_storage_error(settings.data_dir, exc, explicit_override=explicit_override)

        if args.blackbox_cmd == "simulate":
            cand_data = runtime.policy.model_dump()
            if args.max_session_usd is not None:
                cand_data["max_session_usd"] = float(args.max_session_usd)
            cand_data["rug_pull_mode"] = "quarantine"
            cand_data["provenance_guard_mode"] = "block"
            cand_data["failover_on_refusal"] = True
            res = PolicyTimeMachine(runtime.ledger).simulate_blast_radius(
                runtime.policy, GuardrailPolicy(**cand_data)
            )
            print(json.dumps(res.to_dict(), indent=2))
            return 0

        if args.blackbox_cmd == "autopilot":
            ledger = runtime.ledger
            saved_policy = ledger.get_active_policy()
            current_policy = runtime.policy
            if saved_policy is not None:
                try:
                    current_policy = GuardrailPolicy(**saved_policy)
                except (TypeError, ValueError):
                    current_policy = runtime.policy
            ap = BlackBoxAutopilot(ledger, runtime.sentinel_verifier)
            res = ap.run_cycle(
                current_policy,
                apply_callback=lambda p: ledger.save_active_policy(p.model_dump()),
                audit_only=bool(args.audit_only),
            )
            print(json.dumps(res, indent=2))
            return 0

        if args.blackbox_cmd == "autopsy":
            cap = export_autopsy_capsule(
                session_id=args.session_id,
                policy=runtime.policy,
                ledger=runtime.ledger,
                verifier=runtime.sentinel_verifier,
                org_name=runtime.settings.org_name,
            )
            if args.html is not None:
                args.html.parent.mkdir(parents=True, exist_ok=True)
                args.html.write_text(cap["html"], encoding="utf-8")
            out = {k: v for k, v in cap.items() if k != "html"}
            print(json.dumps(out, indent=2))
            return 0

        if args.blackbox_cmd == "verify-chain":
            res = FlightRecorder(runtime.ledger).verify_session_chain(args.session_id)
            print(json.dumps(res, indent=2))
            return 0 if res["valid"] else 1

        parser.parse_args(["blackbox", "--help"])
        return 0

    effective_data_dir = getattr(args, "sub_data_dir", None) or args.data_dir
    explicit_override = bool(effective_data_dir or os.environ.get("CACHESURGEON_DATA_DIR", "").strip())
    settings_kwargs = {"data_dir": effective_data_dir.resolve()} if effective_data_dir else {}
    settings = CacheSurgeonSettings(**settings_kwargs)

    if args.command == "spend":
        if not settings.db_path.is_file():
            err_console.print("Select an existing data directory with --data-dir.")
            return 1
        try:
            ledger = TelemetryLedger(settings.db_path)
            if args.spend_cmd == "pending":
                print(json.dumps(ledger.pending_spend(), indent=2))
                return 0
            key = os.environ.get(args.owner_key_env, "").strip()
            if not key or key not in settings.proxy_api_keys:
                err_console.print("The owner variable must contain a configured gateway proxy key.")
                return 1
            if not (settings.data_dir / "sentinel_node.key").is_file():
                err_console.print("The existing Sentinel node key is required to attribute spend.")
                return 1
            verifier = SentinelVerifier(data_dir=settings.data_dir)
            label = "default" if args.session.lower() == "default" else args.session
            budget = f"{verifier.principal_scope(key)}:{label}"
            ledger.assign_legacy_spend(label, budget, args.request_id)
        except (OSError, sqlite3.Error, ValueError) as exc:
            err_console.print(str(exc), markup=False)
            return 1
        console.print("Spend attribution confirmed.")
        return 0

    if args.command == "sentinel":
        if args.sentinel_cmd == "provider-event":
            try:
                evidence = TelemetryLedger.latest_provider_event(settings.data_dir / "cachesurgeon.db", args.request_id)
            except (OSError, sqlite3.Error, ValueError):
                err_console.print("Unable to read provider events from the selected ledger.")
                return 1
            if evidence is None:
                err_console.print("No matching provider event.")
                return 1
            print(json.dumps(evidence, indent=2))
            return 0
        try:
            runtime = _init_runtime(settings)
        except (OSError, sqlite3.Error, ValueError) as exc:
            return _print_storage_error(settings.data_dir, exc, explicit_override=explicit_override)
        if args.sentinel_cmd == "audit":
            status = runtime.sentinel_status()
            pins = runtime.ledger.list_tool_pins()
            forensics = runtime.schema_tax.build_forensics_report(runtime.ledger)
            attr = forensics.get("attribution")
            if isinstance(attr, dict):
                attr["seats"] = attr.get("by_seat", [])
                attr["repos"] = attr.get("by_repo", [])
            if getattr(args, "as_json", False):
                print(json.dumps({"status": status, "pins": pins, "forensics": forensics}, indent=2))
                return 0

            pin_table = Table(title="CacheSurgeon Sentinel — MCP Tool Pins & Schema Tax")
            pin_table.add_column("Tool", style="cyan")
            pin_table.add_column("Status", style="bold")
            pin_table.add_column("Avg Tokens", justify="right")
            pin_table.add_column("Calls / Decls", justify="right")
            pin_table.add_column("Est. Waste $/mo", justify="right", style="yellow")
            tax_by_name = {e["tool_name"]: e for e in forensics.get("schema_tax", [])}
            for p in pins:
                tname = str(p.get("tool_name") or "")
                tax = tax_by_name.get(tname, {})
                pin_table.add_row(
                    tname,
                    str(p.get("status") or "pinned"),
                    str(p.get("avg_schema_tokens", 0)),
                    f"{p.get('seen_calls', 0)}/{p.get('seen_declarations', 0)}",
                    f"${float(tax.get('est_monthly_waste_usd', 0.0)):.4f}",
                )
            console.print(pin_table)

            fix_cards = forensics.get("fix_cards", [])
            if fix_cards:
                fc_table = Table(title="Opt-In Forensic Fix Cards")
                fc_table.add_column("Kind", style="magenta")
                fc_table.add_column("Severity", style="bold")
                fc_table.add_column("Title")
                fc_table.add_column("Impact $/mo", justify="right", style="green")
                for c in fix_cards:
                    fc_table.add_row(
                        str(c.get("kind", "")),
                        str(c.get("severity", "")),
                        str(c.get("title", "")),
                        f"${float(c.get('monthly_usd_impact', 0.0)):.2f}",
                    )
                console.print(fc_table)
            return 0

        if args.sentinel_cmd == "verify":
            res = runtime.sentinel_verifier.run_verification()
            if getattr(args, "as_json", False):
                print(json.dumps(res.to_dict(), indent=2))
                return 0 if res.passed else 1
            badge = "[bold green]PASSED[/bold green]" if res.passed else "[bold red]FAILED[/bold red]"
            console.print(
                Panel(
                    f"Status: {badge}  (rounds={res.rounds_run})\n"
                    f"Benign Replay: {res.benign_replay_total} checks, {res.benign_false_positives} false positives\n"
                    f"Exploit Suite: {res.exploit_blocked}/{res.exploit_suite_total} blocked\n"
                    f"Schema-Tax Delta: {res.token_delta_estimate} tokens/turn (~${res.monthly_usd_delta:.4f}/mo)\n"
                    f"Ed25519 Receipt: [cyan]{res.receipt_token[:56]}...[/cyan]\n"
                    f"Node Public Key: [dim]{runtime.sentinel_verifier.public_key_b64}[/dim]",
                    title=f"CacheSurgeon Sentinel Verification ({res.verification_id})",
                    border_style="green" if res.passed else "red",
                )
            )
            return 0 if res.passed else 1

        if args.sentinel_cmd == "attest":
            from cachesurgeon.sentinel.governance import build_governance_attestation

            bundle = build_governance_attestation(
                policy=runtime.policy,
                ledger=runtime.ledger,
                verifier=runtime.sentinel_verifier,
                org_name=runtime.settings.org_name,
            )
            if getattr(args, "as_json", False):
                print(json.dumps(bundle, indent=2))
                return 0
            att = bundle["attestation"]
            console.print(
                Panel(
                    f"Org: [bold]{att['org_name']}[/bold]  Profile: [cyan]{att['governance_profile']}[/cyan]\n"
                    f"Policy Hash: {att['policy_hash']}  Zero-Plaintext Secrets: {att['zero_plaintext_secrets']}\n"
                    f"MCP Pins: {att['mcp_supply_chain']['pinned_count']} pinned, "
                    f"{att['mcp_supply_chain']['quarantined_count']} quarantined\n"
                    f"Verifier: passed={att['verifier_proof']['passed']} "
                    f"(benign FP={att['verifier_proof']['benign_false_positives']}, "
                    f"exploits={att['verifier_proof']['exploit_blocked']}/{att['verifier_proof']['exploit_suite_total']})\n"
                    f"Ed25519 Attestation: [green]{bundle['attestation_token'][:56]}...[/green]\n"
                    f"Node Public Key: [dim]{bundle['node_public_key']}[/dim]",
                    title="CacheSurgeon Governance Attestation (Offline Ed25519)",
                    border_style="cyan",
                )
            )
            return 0

        parser.parse_args(["sentinel", "--help"])
        return 0

    if args.command == "license":
        if args.lic_cmd == "keygen":
            priv, pub = generate_keypair()
            console.print(
                Panel(
                    f"[bold yellow]PRIVATE KEY (KEEP SECRET — VENDOR ONLY):[/bold yellow]\n{priv}\n\n"
                    f"[bold cyan]PUBLIC KEY (SET AS CACHESURGEON_PUBLIC_KEY_B64):[/bold cyan]\n{pub}",
                    title="CacheSurgeon Ed25519 Keypair",
                )
            )
            return 0
        if args.lic_cmd == "issue":
            key = issue_license_key(
                private_key_b64=args.private_key,
                tier=args.tier,
                org=args.org,
                seats=args.seats,
                valid_days=args.days,
            )
            console.print(Panel(key, title=f"Signed {args.tier.upper()} License for {args.org}"))
            return 0
        if args.lic_cmd == "verify":
            status = verify_license_key(args.key, args.public_key)
            console.print(status)
            return 0 if status.valid else 1
        parser.parse_args(["license", "--help"])
        return 0

    if args.command == "receipt":
        try:
            runtime = _init_runtime(settings)
        except (OSError, sqlite3.Error, ValueError) as exc:
            return _print_storage_error(settings.data_dir, exc, explicit_override=explicit_override)
        live_only = bool(getattr(args, "live_only", False))
        license_status = runtime.license
        org_name = license_status.org if license_status.tier != "community" else settings.org_name
        html = render_executive_receipt_html(
            org_name=org_name,
            tier=license_status.tier,
            summary=runtime.ledger.summary(include_demo=not live_only),
            incidents=runtime.ledger.recent_incidents(25, include_demo=not live_only),
            scope="live" if live_only else "all",
        )
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(html, encoding="utf-8")
        console.print(f"[green]Executive receipt written to {args.out.resolve()}[/green]")
        return 0

    if args.command == "demo":
        try:
            runtime = _init_runtime(settings)
        except (OSError, sqlite3.Error, ValueError) as exc:
            return _print_storage_error(settings.data_dir, exc, explicit_override=explicit_override)
        snap = asyncio.run(runtime.run_demo_simulation())
        s = snap["summary"]
        table = Table(title="CacheSurgeon Live Simulation Results")
        table.add_column("Metric", style="cyan")
        table.add_column("Value", style="bold green")
        table.add_row("Total Requests", str(s["total_requests"]))
        table.add_row("Prefix Cache Hit Rate", f"{s['cache_hit_pct']}%")
        table.add_row("Simulated Spend Saved (Demo)", f"${s['total_saved_usd']:.4f} ({s['savings_pct']}%)")
        table.add_row("Secrets / PII Blocked", str(s["secrets_redacted"]))
        table.add_row("Runaway Loops Halted", str(s["loops_halted"]))
        console.print(table)
        return 0

    host = getattr(args, "host", "127.0.0.1")
    port = getattr(args, "port", 8787)
    try:
        app = create_app(settings=settings)
    except (OSError, sqlite3.Error, ValueError) as exc:
        return _print_storage_error(settings.data_dir, exc, explicit_override=explicit_override)
    server = _GatewayServer(
        uvicorn.Config(app, host=host, port=port, log_level="info"),
        host=host,
        port=port,
        data_dir=settings.data_dir,
    )
    server.run()
    return 0 if server.started else 1


if __name__ == "__main__":
    sys.exit(main())
