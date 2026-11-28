"""Command-line interface for CacheSurgeon (`start`, `receipt`, `license`, `demo`)."""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

import uvicorn
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from cachesurgeon import __version__
from cachesurgeon.config import CacheSurgeonSettings
from cachesurgeon.licensing import generate_keypair, issue_license_key, verify_license_key
from cachesurgeon.proxy.server import CacheSurgeonRuntime, create_app
from cachesurgeon.receipts import render_executive_receipt_html

console = Console()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cachesurgeon",
        description="CacheSurgeon — Active AI Agent Prefix-Cache Surgeon, Secret Vault & Circuit Breaker.",
    )
    parser.add_argument("--data-dir", type=Path, default=None, help="SQLite ledger directory.")
    sub = parser.add_subparsers(dest="command")

    start_p = sub.add_parser("start", help="Launch the proxy gateway and Power-Grid Cockpit UI.")
    start_p.add_argument("--host", default="127.0.0.1")
    start_p.add_argument("--port", type=int, default=8787)

    receipt_p = sub.add_parser("receipt", help="Export the printable Executive ROI & Security Receipt.")
    receipt_p.add_argument("--out", type=Path, default=Path("cachesurgeon-receipt.html"))

    sub.add_parser("demo", help="Run a 5-turn runaway-agent + secret-leak simulation into the ledger.")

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
    ver_p.add_argument("--public-key", required=True)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    settings_kwargs = {"data_dir": args.data_dir.resolve()} if args.data_dir else {}
    settings = CacheSurgeonSettings(**settings_kwargs)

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
        runtime = CacheSurgeonRuntime(settings)
        html = render_executive_receipt_html(
            org_name=settings.org_name,
            tier=runtime.license.tier,
            summary=runtime.ledger.summary(),
            incidents=runtime.ledger.recent_incidents(25),
        )
        args.out.write_text(html, encoding="utf-8")
        console.print(f"[green]Executive receipt written to {args.out.resolve()}[/green]")
        return 0

    if args.command == "demo":
        runtime = CacheSurgeonRuntime(settings)
        snap = asyncio.run(runtime.run_demo_simulation())
        s = snap["summary"]
        table = Table(title="CacheSurgeon Live Simulation Results")
        table.add_column("Metric", style="cyan")
        table.add_column("Value", style="bold green")
        table.add_row("Total Requests", str(s["total_requests"]))
        table.add_row("Prefix Cache Hit Rate", f"{s['cache_hit_pct']}%")
        table.add_row("Verified Spend Saved", f"${s['total_saved_usd']:.4f} ({s['savings_pct']}%)")
        table.add_row("Secrets / PII Blocked", str(s["secrets_redacted"]))
        table.add_row("Runaway Loops Halted", str(s["loops_halted"]))
        console.print(table)
        return 0

    host = getattr(args, "host", "127.0.0.1")
    port = getattr(args, "port", 8787)
    console.print(
        Panel(
            f"[bold cyan]CacheSurgeon v{__version__}[/bold cyan] listening on "
            f"[bold white]http://{host}:{port}[/bold white]\n"
            f"OpenAI / Codex / Ollama base URL: [green]http://{host}:{port}/v1[/green]\n"
            f"Anthropic / Claude Code base URL: [green]http://{host}:{port}[/green]",
            title="CACHESURGEON GATEWAY",
            border_style="yellow",
        )
    )
    app = create_app(settings=settings)
    uvicorn.run(app, host=host, port=port, log_level="info")
    return 0


if __name__ == "__main__":
    sys.exit(main())
