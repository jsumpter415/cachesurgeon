"""Printable Executive ROI & Security Compliance Receipt generator."""

from __future__ import annotations

from datetime import datetime, timezone
from html import escape
from typing import Any


def render_executive_receipt_html(
    org_name: str,
    tier: str,
    summary: dict[str, Any],
    incidents: list[dict[str, Any]],
) -> str:
    """Produces a self-contained, print-to-PDF Executive Savings & Security Receipt."""
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    monthly_projected = round(float(summary.get("total_saved_usd", 0.0)) * 30.0, 2)
    incident_rows = "".join(
        f"""
        <tr>
          <td>{escape(str(inc.get('created_at', ''))[:19].replace('T', ' '))}</td>
          <td><code>{escape(str(inc.get('kind', '')))}</code></td>
          <td>{escape(str(inc.get('severity', '')))}</td>
          <td>{escape(str(inc.get('summary', '')))}</td>
        </tr>
        """
        for inc in incidents[:15]
    ) or '<tr><td colspan="4">No security or runaway-loop incidents recorded yet.</td></tr>'

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>CacheSurgeon — Executive ROI &amp; Security Receipt</title>
  <style>
    :root {{
      --bg: oklch(0.98 0.005 90);
      --ink: oklch(0.16 0.015 245);
      --muted: oklch(0.45 0.015 245);
      --border: oklch(0.84 0.012 245);
      --emerald: oklch(0.46 0.14 155);
      --amber: oklch(0.55 0.15 70);
      --coral: oklch(0.52 0.18 24);
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      padding: 2rem;
      font-family: "Space Grotesk", system-ui, -apple-system, sans-serif;
      background: var(--bg);
      color: var(--ink);
      line-height: 1.5;
    }}
    .sheet {{
      max-width: 56rem;
      margin: 0 auto;
      border: 1px solid var(--border);
      padding: 2rem;
      border-radius: 0.5rem;
    }}
    header {{
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 1rem;
      border-bottom: 2px solid var(--ink);
      padding-bottom: 1rem;
      margin-bottom: 1.5rem;
    }}
    h1 {{ margin: 0; font-size: clamp(1.5rem, 1.25rem + 1.2vw, 2.25rem); letter-spacing: -0.03em; }}
    .meta {{ font-family: ui-monospace, monospace; font-size: 0.875rem; color: var(--muted); }}
    .grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(11rem, 1fr));
      gap: 1rem;
      margin-bottom: 1.5rem;
    }}
    .metric {{
      border: 1px solid var(--border);
      padding: 1rem;
      border-radius: 0.375rem;
    }}
    .metric-label {{ font-family: ui-monospace, monospace; font-size: 0.75rem; color: var(--muted); text-transform: uppercase; }}
    .metric-val {{ font-family: ui-monospace, monospace; font-size: 1.5rem; font-weight: 700; font-variant-numeric: tabular-nums; margin-top: 0.25rem; }}
    .emerald {{ color: var(--emerald); }}
    .amber {{ color: var(--amber); }}
    .coral {{ color: var(--coral); }}
    table {{ width: 100%; border-collapse: collapse; font-size: 0.875rem; margin-top: 0.75rem; }}
    th, td {{ text-align: left; padding: 0.5rem; border-bottom: 1px solid var(--border); }}
    th {{ font-family: ui-monospace, monospace; font-size: 0.75rem; text-transform: uppercase; color: var(--muted); }}
    .actions {{ margin-top: 1.5rem; display: flex; gap: 0.75rem; }}
    button {{
      min-height: 2.75rem;
      padding: 0.5rem 1rem;
      border-radius: 0.375rem;
      border: 1px solid var(--ink);
      background: var(--ink);
      color: var(--bg);
      font-weight: 600;
      cursor: pointer;
    }}
    @media print {{ .actions {{ display: none; }} body {{ padding: 0; }} .sheet {{ border: none; }} }}
  </style>
</head>
<body>
  <main class="sheet">
    <header>
      <div>
        <h1>CacheSurgeon — ROI &amp; Security Receipt</h1>
        <p class="meta">Organization: {escape(org_name)} • Tier: {escape(tier.upper())}</p>
      </div>
      <div class="meta">Generated: {generated}</div>
    </header>

    <section class="grid">
      <div class="metric">
        <div class="metric-label">Verified Spend Saved</div>
        <div class="metric-val emerald">${summary.get('total_saved_usd', 0.0):.4f}</div>
        <div class="meta">{summary.get('savings_pct', 0.0)}% reduction • Est. ${monthly_projected:,.2f}/mo at current run-rate</div>
      </div>
      <div class="metric">
        <div class="metric-label">KV Prefix Cache Hit</div>
        <div class="metric-val">{summary.get('cache_hit_pct', 0.0)}%</div>
        <div class="meta">{summary.get('cache_misses_prevented', 0)} broken-prefix misses healed</div>
      </div>
      <div class="metric">
        <div class="metric-label">Secrets Blocked</div>
        <div class="metric-val coral">{summary.get('secrets_redacted', 0)}</div>
        <div class="meta">Zero raw credentials persisted</div>
      </div>
      <div class="metric">
        <div class="metric-label">Runaway Loops Stopped</div>
        <div class="metric-val amber">{summary.get('loops_halted', 0)}</div>
        <div class="meta">{summary.get('total_requests', 0)} total agent turns audited</div>
      </div>
    </section>

    <section>
      <h2>Compliance &amp; Guardrail Incident Log</h2>
      <table>
        <thead>
          <tr><th>Timestamp (UTC)</th><th>Event</th><th>Severity</th><th>Summary</th></tr>
        </thead>
        <tbody>{incident_rows}</tbody>
      </table>
    </section>

    <div class="actions">
      <button type="button" onclick="window.print()">Print / Save PDF for Expense Approval</button>
    </div>
  </main>
</body>
</html>"""
