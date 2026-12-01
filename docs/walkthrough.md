# CacheSurgeon v0.1.0 — Walkthrough

Built, validated, and GitHub-packaged **CacheSurgeon** at `/Users/jonathansumpter/.gemini/antigravity/scratch/cachesurgeon`.

> [!TIP]
> Set `/Users/jonathansumpter/.gemini/antigravity/scratch/cachesurgeon` as your active workspace.

---

## 1. Core 5-Stage Active Engine (`cachesurgeon/engine/`)
- **[prefix_surgeon.py](file:///Users/jonathansumpter/.gemini/antigravity/scratch/cachesurgeon/cachesurgeon/engine/prefix_surgeon.py)**: Deterministic tool array & JSON schema canonicalization, volatile system timestamp/trace-ID relocation to trailing user turn, automatic Anthropic `cache_control` breakpoint injection, and SHA-256 Prefix-Diff X-Ray.
- **[ttl_warmer.py](file:///Users/jonathansumpter/.gemini/antigravity/scratch/cachesurgeon/cachesurgeon/engine/ttl_warmer.py)**: **Cache TTL Metadata Tracker** — `v0.1.0` runtime observes session TTL metadata only (does not run idle eligibility checks or send background keep-alive pings; the TTL tracker retains no prompts or upstream API keys).
- **[secret_vault.py](file:///Users/jonathansumpter/.gemini/antigravity/scratch/cachesurgeon/cachesurgeon/engine/secret_vault.py)**: Reversible egress firewall scrubbing AWS, OpenAI/Stripe, Anthropic, Google, GitHub, Slack, JWT, PEM, DB URLs, and PII into opaque session tokens with zero plaintext credentials stored in SQLite or receipts.
- **[tool_firewall.py](file:///Users/jonathansumpter/.gemini/antigravity/scratch/cachesurgeon/cachesurgeon/engine/tool_firewall.py)**: **In-Flight Tool-Call / MCP Execution Firewall** inspecting OpenAI `tool_calls` and Anthropic `tool_use` responses *before* execution to block `rm -rf`, `DROP TABLE`, `curl | bash`, SSH key reads, secret exfiltration, and force-pushes to `main`.
- **[circuit_breaker.py](file:///Users/jonathansumpter/.gemini/antigravity/scratch/cachesurgeon/cachesurgeon/engine/circuit_breaker.py)** & **[cascade_router.py](file:///Users/jonathansumpter/.gemini/antigravity/scratch/cachesurgeon/cachesurgeon/engine/cascade_router.py)**: Semantic loop detection (`warn` / autonomous `pivot` / HTTP `429` hard `trip`), hard USD session caps, **same-family safe failover** by default (`claude-opus-4 → claude-sonnet-4`, `gpt-4.1 → gpt-4.1-mini`), opt-in local Ollama failover, and exact `X-CacheSurgeon-Overhead-Ms` telemetry.

## 2. Proxy, SQLite Ledger, Offline Ed25519 Licensing & Cockpit
- **[server.py](file:///Users/jonathansumpter/.gemini/antigravity/scratch/cachesurgeon/cachesurgeon/proxy/server.py)**, **[ledger.py](file:///Users/jonathansumpter/.gemini/antigravity/scratch/cachesurgeon/cachesurgeon/storage/ledger.py)**, **[keys.py](file:///Users/jonathansumpter/.gemini/antigravity/scratch/cachesurgeon/cachesurgeon/licensing/keys.py)**, **[receipts.py](file:///Users/jonathansumpter/.gemini/antigravity/scratch/cachesurgeon/cachesurgeon/receipts.py)**, **[cli.py](file:///Users/jonathansumpter/.gemini/antigravity/scratch/cachesurgeon/cachesurgeon/cli.py)**
- **Power-Grid Telemetry Cockpit** ([cachesurgeon/web/](file:///Users/jonathansumpter/.gemini/antigravity/scratch/cachesurgeon/cachesurgeon/web/index.html)): Live on `http://127.0.0.1:8787`.

## 3. Bespoke Public Landing Site (`site/`)
Built with a **Swiss Clinical Operating Theater** aesthetic (warm archival bone-paper ground, obsidian inset **Live Surgical Table**, scrub-teal/vermilion accents, fluid `clamp()` typography, zero static `px` font sizes, `44px+` touch targets, zero generic SaaS templates):
- **[index.html](file:///Users/jonathansumpter/.gemini/antigravity/scratch/cachesurgeon/site/index.html)**, **[tokens.css](file:///Users/jonathansumpter/.gemini/antigravity/scratch/cachesurgeon/site/tokens.css)**, **[styles.css](file:///Users/jonathansumpter/.gemini/antigravity/scratch/cachesurgeon/site/styles.css)**, **[app.js](file:///Users/jonathansumpter/.gemini/antigravity/scratch/cachesurgeon/site/app.js)**: Live on `http://127.0.0.1:8788`.
- Features the **4-Specimen Live Surgical Table** (`01 Broken Prefix`, `02 Leaked .env`, `03 Rogue rm -rf`, `04 TTL Math (Demo)`), live **Team Bleed & ROI Calculator**, **5-Stage Clinical Architecture Anatomy**, and interactive **Monthly/Annual Open-Core Licensing Ledger**.

## 4. GitHub Release Packaging
- Initialized clean `main` branch with **[LICENSE](file:///Users/jonathansumpter/.gemini/antigravity/scratch/cachesurgeon/LICENSE)** (MIT), **[.gitignore](file:///Users/jonathansumpter/.gemini/antigravity/scratch/cachesurgeon/.gitignore)**, **[Dockerfile](file:///Users/jonathansumpter/.gemini/antigravity/scratch/cachesurgeon/Dockerfile)**, **[docker-compose.yml](file:///Users/jonathansumpter/.gemini/antigravity/scratch/cachesurgeon/docker-compose.yml)**, **[ci.yml](file:///Users/jonathansumpter/.gemini/antigravity/scratch/cachesurgeon/.github/workflows/ci.yml)** (Python 3.11 & 3.12 pytest + CLI CI), **[pages.yml](file:///Users/jonathansumpter/.gemini/antigravity/scratch/cachesurgeon/.github/workflows/pages.yml)** (auto-deploys `site/` to GitHub Pages), and launch **[README.md](file:///Users/jonathansumpter/.gemini/antigravity/scratch/cachesurgeon/README.md)**.

---

## Verification Results

1. **Automated Tests**: `12 passed in 0.57s` via `.venv/bin/pytest -v` covering Prefix Surgeon, Secret Vault, Circuit Breaker, Tool-Call Firewall, TTL Warmer, Same-Family Failover, E2E proxy, Ed25519 licensing, and CSS design mandates across both `cachesurgeon/web/` and `site/`.
2. **Live Local Ollama (`gemma4:e4b`) Proof**: Shuffled tools + drifting timestamps healed to byte-identical hash `1cdfcd90f801b71c` with `84.3%` GPU cache hit (`225/267` tokens cached, `574.5ms` avg TTFT).
3. **Browser Visual Audits (`1440×900` & `375×812`)**:
   - Cockpit (`http://127.0.0.1:8787`): `0` console errors, `0` failed requests, `0` horizontal overflow, all controls `>= 44px`.
   - Public Landing Site (`http://127.0.0.1:8788`): `0` console errors, `0` failed requests, `0` horizontal overflow across `1440px` and `375px`, all 21 interactive controls `>= 44px`, and all 3 audit polish items fixed (mobile non-sticky header, single-line `04 TTL Warmer` tab, aligned `12.4x` / `net +11.4x` TTL readout).

![CacheSurgeon Public Landing Site Audit](/Users/jonathansumpter/.gemini/antigravity/brain/b3200f76-2eff-43c4-99b0-632f86796a02/browser_evidence/2d3f0bf2-b9f1-4f85-9643-2c1abe4845c2/final_step_12.png)

---

## Publish to GitHub in 2 Commands

```bash
cd /Users/jonathansumpter/.gemini/antigravity/scratch/cachesurgeon
gh repo create cachesurgeon --public --source=. --remote=origin --push
```
*(Then enable **Settings → Pages → Source: GitHub Actions** and your public landing site auto-publishes via `.github/workflows/pages.yml`.)*
