# AgentValve — Active AI Agent Cost, Cache & Guardrail Gateway

## Goal Description

Build a genuinely differentiated, sellable B2B developer & enterprise infrastructure product—working title **AgentValve**—in a dedicated new project directory (`/Users/jonathansumpter/.gemini/antigravity/scratch/agentvalve`).

Market research confirms a sharp blind spot across existing gateways (**LiteLLM**, **Portkey**, **Bifrost**, and now maintenance-mode **Helicone**): they act as **passive pipes** for stateless requests. None of them actively heal the silent failure modes unique to *autonomous multi-step coding agents* (Codex, Claude Code, Cursor, Antigravity, CI agents, and your Product Behavior Investigator):

1. **Silent 0% Prompt-Cache Destruction**: Randomized tool-array/JSON-key ordering and per-second timestamps inside system prompts invalidate strict prefix caching on OpenAI, Anthropic, Gemini, and Ollama—multiplying token bills 3×–10× and adding 50+ seconds of redundant prefill per loop step.
2. **Unbounded "Denial of Wallet" Loops (OWASP LLM10)**: Agents trapped in failing edit → test → error retry cycles look like valid individual HTTP calls, silently draining corporate API budgets overnight.
3. **Accidental Secret & `.env` Exfiltration**: Autonomous agents routinely inspect configs or dump shell output (`printenv`) into external cloud LLM contexts.
4. **Zero-Friction Proof of Value**: Without warm industry buyers, distribution must be **Product-Led Growth (PLG)**—installable in one command, showing undeniable dollar savings and blocked leaks within 60 seconds, with a shareable **Executive ROI & Security Receipt** engineers can hand straight to a CTO to expense a Pro/Team license.

```mermaid
flowchart LR
    Agent["Coding Agent / IDE\n(Codex, Claude Code, Horizon Zero, PBI)"] -->|1 env var swap| Proxy["AgentValve Proxy\n(OpenAI + Anthropic + Ollama)"]
    subgraph Pipeline["Active In-Flight Protection & Acceleration Pipeline"]
        direction TB
        Vault["1. Reversible Secret & PII Vault\n(Regex + Entropy Scrubber)"]
        Surgeon["2. Prefix-Cache Surgeon\n(Tool Sort + Timestamp Relocation + Anthropic Breakpoints)"]
        Breaker["3. Loop & Spend Circuit Breaker\n(Fingerprint Window + Budget Caps + Pivot Injection)"]
        Router["4. Smart Cascade Router\n(Local/Cheap vs Frontier + Live Pricing Ledger)"]
        Vault --> Surgeon --> Breaker --> Router
    end
    Proxy --> Pipeline
    Pipeline -->|Healed, Redacted, Cached Request| Upstream["Upstream LLMs\n(OpenAI / Anthropic / Gemini / Local Ollama)"]
    Pipeline --> DB[("SQLite Telemetry\n& Audit Ledger")]
    DB --> Cockpit["Power-Grid Cockpit UI\n(Live Savings, Prefix X-Ray, Receipts, License Gate)"]
```

---

## User Review Required

> [!IMPORTANT]
> **Commercial Packaging & Open-Core Boundary**: This plan proposes an **Open-Core** model designed for zero-cold-outreach distribution:
> - **Community / Free Tier** (MIT or Apache-2.0): Full Prefix-Cache Surgeon, Live Savings Dashboard, Local Ollama Turbo Mode, and Basic Secret Detection—gives developers an undeniable instant win they will star and share.
> - **Pro (\$49/mo) & Team/On-Prem (\$299–\$1,499/mo)** (verified via offline signed **Ed25519** license keys—no external DRM phone-home required): Reversible Secret Re-Hydration, Custom Org DLP Rules, Hard Circuit-Breaker Auto-Pivot & Cascade Routing, Multi-Workspace Budgets, and Branded Executive PDF/HTML Compliance & Savings Receipts.

> [!IMPORTANT]
> **Standalone Product vs. Integration with Horizon Zero & Codex PBI**: AgentValve will be built as a completely clean, standalone repository (`/Users/jonathansumpter/.gemini/antigravity/scratch/agentvalve`) with zero dependency on Horizon Zero—while working out-of-the-box as a drop-in proxy for Horizon Zero, Codex, Claude Code, and your Product Behavior Investigator via a single `OPENAI_BASE_URL` or `ANTHROPIC_BASE_URL` env var.

---

## Open Questions

> [!IMPORTANT]
> Please confirm your preferences on these four decisions before we start building:
> 1. **Product Name**: Do you like **AgentValve**, or prefer another name (e.g., **CacheBreaker**, **PrefixGuard**, **BreakerBox**, or a name you have in mind)?
> 2. **v1 Distribution Format**: Should v1 target **PyPI CLI + Self-Hosted Docker + Live Web Cockpit** (fastest path for solo devs and on-prem security teams), or do you also want a **Cloudflare Workers edge proxy** included in v1?
> 3. **Built-In Live Demo / Simulator Mode**: Should we include a 1-click **"Simulate Runaway Agent & Leak"** button inside the Cockpit so prospective buyers (and HN/Product Hunt visitors) can watch Prefix Healing, Secret Blocking, and Circuit Breaking fire live in 5 seconds *even without connecting an API key*? *(Strongly recommended for conversion.)*
> 4. **Checkout & Licensing Integration**: Should we build the offline **Ed25519 License Key Generator + Validator** now (ready to plug straight into Stripe Payment Links or LemonSqueezy webhooks), and keep the pricing page/upgrade modal wired inside the Cockpit?

---

## Proposed Changes

Project root: `/Users/jonathansumpter/.gemini/antigravity/scratch/agentvalve/`

### 1. Core Package & Configuration (`agentvalve/`)

#### [NEW] pyproject.toml
Defines the installable `agentvalve` CLI (`agentvalve start`, `agentvalve receipt`, `agentvalve license`, `agentvalve demo`), Python 3.11+ dependencies (`fastapi`, `uvicorn`, `httpx`, `pydantic`, `cryptography`, `rich`), and `pytest` dev tooling.

#### [NEW] Dockerfile & docker-compose.yml
Single-command self-hosted deployment (`docker compose up`) with persistent SQLite volume (`/data/agentvalve.db`) and zero external database requirements—critical for enterprise security teams evaluating on-prem tools.

#### [NEW] agentvalve/config.py
Typed Pydantic settings loaded from `agentvalve.toml` + environment variables (`AGENTVALVE_UPSTREAM_*`, `AGENTVALVE_MAX_SESSION_USD`, `AGENTVALVE_LOOP_THRESHOLD`, `AGENTVALVE_LICENSE_KEY`), plus an updatable **Model Pricing Registry** (input, cached-input, and output USD/1M-token rates across OpenAI, Anthropic, Gemini, and Local/\$0 models).

---

### 2. Active Pipeline Engines (`agentvalve/engine/`)

#### [NEW] agentvalve/engine/prefix_surgeon.py
The core **Prefix-Cache Surgeon** & **Byte-Level X-Ray Diff Engine**:
- **Tool Canonicalizer**: Sorts `tools` deterministically by function name and recursively canonicalizes all nested JSON schema keys (`sort_keys=True`).
- **Volatile Metadata Relocator**: Extracts per-second ISO timestamps (`YYYY-MM-DDTHH:MM:SS`), UUID request/trace IDs, and ephemeral counters from `system` / `developer` prompts and relocates them into a trailing note on the *latest user message* (never breaking the static prefix above it).
- **Anthropic Breakpoint Injector**: Automatically appends `cache_control: {"type": "ephemeral"}` onto the last tool definition and static system block when routing to Anthropic `/v1/messages` if absent.
- **Prefix-Diff X-Ray**: Computes SHA-256 hashes of the raw prefix vs. healed prefix across consecutive requests in a session, recording the exact cause of any prevented cache miss (`tool_order_drift`, `volatile_timestamp`, `missing_cache_control`) and estimating exact USD saved.

```python
@dataclass(frozen=True)
class PrefixHealReport:
    raw_prefix_hash: str
    healed_prefix_hash: str
    fixes_applied: list[str]  # e.g. ["sorted_tools", "relocated_system_timestamp", "anthropic_cache_control"]
    relocated_snippets: list[str]
    estimated_tokens_protected: int
```

#### [NEW] agentvalve/engine/secret_vault.py
**Reversible Secret & PII Egress Firewall**:
- High-precision detectors for AWS keys (`AKIA...`), OpenAI/Anthropic/Stripe keys (`sk-...`), Google API keys (`AIza...`), GitHub tokens (`ghp_...`, `github_pat_...`), JWTs, PEM private key blocks, database connection strings (`postgres://`, `mongodb+srv://`), and optional PII (email/SSN/credit-card Luhn-validated).
- Replaces matches with deterministic per-session opaque tokens (`__AV_SECRET_AWS_01__`) before upstream transmission.
- Supports **Strict Mode** (permanent redaction) and **Reversible Mode** (Pro/Team: transparently re-hydrates safe tokens in streamed tool-call arguments if explicitly allowlisted for local execution).
- Logs only hashed fingerprints, detector category, and byte offsets—**never stores raw secrets in SQLite**.

#### [NEW] agentvalve/engine/circuit_breaker.py
**Agent-Loop & Denial-of-Wallet Circuit Breaker**:
- Maintains a sliding window per `session_id` / `api_key_hash` tracking:
  - Repeated `(tool_name, normalized_args_hash)` or repeated error message fingerprints.
  - Rapid token velocity & rolling session/daily USD spend caps.
- Three configurable enforcement policies:
  1. `warn`: Annotates telemetry & headers (`X-AgentValve-Warning`).
  2. `pivot` *(out-of-the-box differentiator)*: Injects a concise system-level loop-break directive into the next request telling the agent which exact action failed `N` times and forcing a new hypothesis—rescuing stuck autonomous runs instead of just killing them.
  3. `trip`: Hard-stops the runaway session with HTTP `429` + structured JSON diagnostic receipt (`X-AgentValve-Breaker: tripped`).

#### [NEW] agentvalve/engine/cascade_router.py
**Smart Model Cascade & Local Fallback Router**:
- Classifies incoming turns in <1ms using structural heuristics (token count, tool-result-only follow-up, formatting/extraction intent, loop retry state, or explicit `X-AgentValve-Route` header).
- Routes routine steps to configured fast/cheap or local Ollama models and reserves flagship models for high-complexity reasoning—or automatically falls back to local Ollama when cloud providers return `429 RESOURCE_EXHAUSTED`!

---

### 3. Multi-Protocol Proxy, Storage & Licensing (`agentvalve/proxy/`, `agentvalve/storage/`, `agentvalve/licensing/`)

#### [NEW] agentvalve/storage/ledger.py
Lightweight async SQLite ledger storing:
- Request telemetry (`provider`, `model`, `prompt_tokens`, `cached_tokens`, `completion_tokens`, `raw_cost_usd`, `actual_cost_usd`, `saved_usd`, `ttft_ms`, `total_ms`, `prefix_fixes`, `route_decision`).
- Security & breaker incidents (`secret_redacted`, `loop_pivoted`, `breaker_tripped`, `cloud_failover_to_local`).
- Aggregated Executive ROI summary queries (`today`, `7d`, `30d`, `all_time`).

#### [NEW] agentvalve/licensing/keys.py
Offline **Ed25519** signed license verification (`free`, `pro`, `team`, `enterprise`) with human-readable keys (`AV-PRO-...`), expiration checks, seat/workspace metadata, and a CLI keygen helper (`agentvalve license issue` for you as the vendor to mint customer keys automatically from Stripe/LemonSqueezy).

#### [NEW] agentvalve/proxy/server.py
High-throughput FastAPI + `httpx.AsyncClient` streaming gateway exposing:
- `POST /v1/chat/completions` (OpenAI / Codex / Cursor / Ollama compatible — full SSE streaming & usage extraction)
- `POST /v1/messages` (Anthropic / Claude Code compatible — full SSE streaming & `cache_control` healing)
- `GET /api/metrics`, `GET /api/events` (live SSE stream to Cockpit UI), `GET /api/xray` (Prefix-Diff X-Ray feed)
- `POST /api/policies` (live toggle of Prefix Surgeon, Secret Vault, Circuit Breaker thresholds, Cascade rules)
- `POST /api/demo/simulate` (runs a realistic multi-turn runaway-agent + secret-leak + cache-heal simulation so anyone can test the full Cockpit in 5 seconds)
- `GET /api/receipt` (generates a standalone, print-to-PDF **Executive ROI & Security Savings Receipt** + anonymized **Shareable Benchmark Card**!)

---

### 4. Power-Grid Telemetry Cockpit UI (`agentvalve/web/`)

Built strictly under the **Antigravity Principal Design & Engineering Directive**:
- **Domain Metaphor**: **High-Voltage Power Grid Breaker Panel & Oscilloscope Telemetry**—matte tungsten-slate surfaces (`oklch(0.14 0.012 240)`), crisp emerald savings meters (`oklch(0.78 0.15 155)`), hazard-amber active breakers (`oklch(0.81 0.16 75)`), and high-alert coral leak blocks (`oklch(0.70 0.18 22)`). Zero generic purple gradients or framework defaults.
- **Typography & Spacing**: Fluid `clamp()` modular scale (zero static `px` font sizes), `Space Grotesk` + `JetBrains Mono` (`tabular-nums`), strict base-4/8 spacing rhythm (`padding < gap`), `44px × 44px` minimum touch targets, `prefers-reduced-motion`, 1:1 DOM/Tab order, full responsive audit at `375px` mobile and `1440px` desktop.

#### [NEW] agentvalve/web/tokens.css
Centralized `oklch()` palette, fluid `clamp()` type scale, and base-4/8 spacing variables.

#### [NEW] agentvalve/web/index.html, styles.css, app.js
Four-panel live engineering cockpit:
1. **Top Breaker Strip**: Total USD Saved, Cache Hit Rate (Before vs. After), Leaks Blocked, Loops Halted, Active Tier Badge, and **1-Click Demo Simulator** + **Export ROI Receipt** buttons.
2. **Live Traffic & Prefix-Diff X-Ray Stream**: Real-time SSE table showing every proxied agent request, cache fixes applied, TTFT, and side-by-side raw vs. healed prefix diff inspector.
3. **Interactive Guardrail Breaker Panel**: Live switches & thresholds for Prefix Surgeon, Secret Vault, Loop Circuit Breaker (`warn` / `pivot` / `trip`), Session USD Cap, and Cloud→Local Failover.
4. **1-Minute Quickstart & ROI Receipt Modal**: Copy-paste setup snippets for **Codex**, **Claude Code**, **Cursor**, **Horizon Zero**, and **Python/Node SDKs**, plus the printable Executive Savings Receipt.

---

## Verification Plan

### Automated Tests
Run full `pytest` suite covering every engine, API contract, streaming proxy behavior, and UI design mandate:
```bash
cd /Users/jonathansumpter/.gemini/antigravity/scratch/agentvalve
.venv/bin/pytest -v
```
Test modules to include:
- `tests/test_prefix_surgeon.py`: Verifies byte-identical prefix hashing across shuffled tool maps + drifting per-second timestamps, timestamp relocation to user tail, and Anthropic `cache_control` injection.
- `tests/test_secret_vault.py`: Verifies detection, deterministic token substitution, reversible re-hydration, and zero plaintext secret persistence in SQLite.
- `tests/test_circuit_breaker.py`: Verifies loop fingerprinting, `warn` / `pivot` / `trip` enforcement, and hard session USD budget stops.
- `tests/test_proxy_e2e.py`: Runs live streaming SSE and non-streaming requests through `AgentValve` against a local mock OpenAI/Anthropic upstream (and optional live local Ollama `gemma4:e4b` integration test) verifying headers, savings math, failover, and Executive Receipt HTML export.
- `tests/test_licensing_and_ui.py`: Verifies Ed25519 key minting/validation/tamper rejection and audits `tokens.css`/`styles.css` for zero `px` font sizes, `oklch()`, `clamp()`, and `prefers-reduced-motion`.

### Manual Verification
1. Start `agentvalve start` and open `http://127.0.0.1:8787`.
2. Inspect rendered Cockpit at both **1440px desktop** and **375px mobile** viewports (using the browser tool for visual audit).
3. Click **Simulate Runaway Agent & Leak** to verify live SSE telemetry, Secret Vault redaction, Prefix-Diff X-Ray, Circuit Breaker trip, and downloadable **Executive ROI Receipt**.
4. Point **Horizon Zero** (`OLLAMA_BASE_URL=http://127.0.0.1:8787/v1`) or **Codex** (`OPENAI_BASE_URL=http://127.0.0.1:8787/v1`) through AgentValve and confirm live real-world cache hits, latency telemetry, and cost tracking.
