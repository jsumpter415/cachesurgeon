# CacheSurgeon — Multi-Channel Launch Kit

> **Live Links**
> - Landing site & Interactive Bleed Calculator: https://cachesurgeon.com
> - CacheSurgeon GitHub (MIT Core, v0.1.0): https://github.com/jsumpter415/cachesurgeon
> - Companion Plugin (Product Behavior Investigator, v1.1.0): https://github.com/jsumpter415/product-behavior-investigator

---

## 1. Show HN (`https://news.ycombinator.com/submit`)

> [!TIP]
> Post Tuesday–Thursday between **8:30 AM and 10:30 AM ET**. Post the **Title + URL** (`https://github.com/jsumpter415/cachesurgeon` or `https://cachesurgeon.com`), then immediately paste the **Maker Comment** below as the first reply. HN strongly favors GitHub links with real measurements and zero marketing hype.

**Title (78 chars):**
```text
Show HN: CacheSurgeon – In-flight prefix-cache healing and tool firewall proxy
```

**URL:**
```text
https://github.com/jsumpter415/cachesurgeon
```

**First Maker Comment:**
```text
Hi HN — I built CacheSurgeon after watching a local coding agent burn 16K+ input tokens on every turn with a 0% KV prefix-cache hit rate.

When I inspected the raw HTTP payloads, the culprits weren't the prompts themselves—they were tiny prefix mutations happening upstream of the model:
1. Randomized tool-definition JSON key/array ordering across turns
2. Per-second timestamps injected into the system prompt and older history turns
3. Missing Anthropic `cache_control` breakpoints on large system/tool blocks

Passive LLM proxies just log the waste after the fact. CacheSurgeon sits at `OPENAI_BASE_URL` / `ANTHROPIC_BASE_URL` and repairs requests in flight (~2ms overhead):

- **Prefix-Cache Surgeon**: Canonically sorts tool schemas, pins/relocates volatile timestamps out of the cached prefix, stabilizes older history turns, and injects Anthropic `cache_control` breakpoints. On our local MLX/Ollama benchmark, Turn 2 cache hits jumped from 0% to 98.7% (109s -> 1.07s).
- **Cache TTL Metadata Tracker**: Observes session TTL window metadata locally (`0.1.0` does not run idle eligibility checks or send background keep-alive pings; the TTL tracker retains no prompts or upstream API keys).
- **Reversible Secret & PII Egress Vault**: Scrubs AWS/GitHub/Stripe/DB credentials before cloud egress and re-hydrates across split SSE streaming chunks so local tool calls keep working.
- **Pre-Execution Tool-Call / MCP Firewall**: Blocks destructive calls (`rm -rf`, `DROP TABLE`, `git push --force`) before the agent executes them.
- **Runaway-Loop Circuit Breaker**: Pivots repeating tool loops and enforces hard USD session caps, with same-family failover by default (no silent cross-model downgrades).

The core gateway, Prefix X-Ray diff UI, and Docker setup are MIT open-source (`pip install git+https://github.com/jsumpter415/cachesurgeon.git`). Interactive demo & bleed calculator: https://cachesurgeon.com

Happy to answer questions on prefix canonicalization edge cases, SSE chunk-boundary re-hydration, or KV-cache behavior across OpenAI / Anthropic / Ollama.
```

---

## 2. Reddit — `r/LocalLLaMA` (Apple Silicon / Ollama / MLX Angle)

**Title:**
```text
I found why my coding agent had 0% KV prefix cache hits on Ollama/MLX (109s -> 1.07s) and open-sourced the proxy that heals it in flight
```

**Body:**
```markdown
If you've run coding agents against local Ollama / MLX models and wondered why Turn 2 still takes 60–100+ seconds even though the context barely changed, inspect the raw JSON payloads:

1. **Tool schema order drifts** between turns (e.g., map iteration order), invalidating the entire KV prefix from token ~200 onward.
2. **Per-second timestamps** inside the system prompt or earlier user turns bust the prefix every single turn.

I built **CacheSurgeon** (MIT open-source, Python/FastAPI, ~2ms proxy overhead) to fix this in flight—for both local Ollama and cloud OpenAI/Anthropic agents:

- **Prefix-Cache Surgeon**: Deterministically sorts tool definitions, relocates volatile timestamps, stabilizes multi-turn history, and injects Anthropic `cache_control` breakpoints.
- **Reversible Secret Vault**: Redacts `.env` keys/tokens before cloud egress and re-hydrates them across split SSE chunks on the way back.
- **Pre-Execution Tool-Call / MCP Firewall**: Blocks `rm -rf`, `DROP TABLE`, force pushes, etc. before execution.
- **Runaway-Loop Circuit Breaker**: Catches stuck agent loops and caps session USD spend.

In our live 2-turn benchmark on Apple Silicon (`gemma4:e4b` via Ollama), Turn 2 cache hits went from **0% → 98.7%** (`16.6s → 1.07s`, and up to 64× faster on deep tool-heavy sessions).

30-second test:
```bash
pip install git+https://github.com/jsumpter415/cachesurgeon.git
cachesurgeon start --port 8787
export OPENAI_BASE_URL="http://127.0.0.1:8787/v1"
```

- GitHub (MIT): https://github.com/jsumpter415/cachesurgeon
- Live interactive diff & ROI calculator: https://cachesurgeon.com

Would love feedback from anyone running OpenHands, Codex, Claude Code, or Cline against local models!
```

---

## 3. Reddit — `r/ClaudeAI` (Anthropic Caching + Prefix Healing + Safety Angle)

**Title:**
```text
Built an open-source local gateway that heals broken Claude prompt caches, injects cache_control breakpoints, and blocks rogue tool calls
```

**Body:**
```markdown
Coding agents resend tens of thousands of tokens every turn—and tiny mutations (tool schema ordering, timestamps, or missing `cache_control` breakpoints) silently make you pay 10× uncached rates.

I open-sourced **CacheSurgeon** (MIT core), a drop-in local proxy (`ANTHROPIC_BASE_URL=http://127.0.0.1:8787`) that operates in flight (~2ms overhead):

1. **Prefix-Cache Surgeon + X-Ray Diff**: Stabilizes tool schemas & timestamps and automatically injects Anthropic `cache_control` breakpoints, with a live side-by-side Prefix X-Ray UI showing exactly what was healed.
2. **Cache TTL Metadata Tracker**: Observes session TTL window metadata locally (`v0.1.0` does not run idle checks or send background pings; the TTL tracker retains no prompts or upstream keys).
3. **Reversible Secret & PII Vault**: Scrubs AWS/GitHub/Stripe keys before egress and re-hydrates across SSE stream boundaries.
4. **Pre-Execution Tool/MCP Firewall + Loop Breaker**: Blocks destructive shell/SQL tool calls and halts infinite retry loops with a hard session USD cap.

Try it locally in 30 seconds:
```bash
pip install git+https://github.com/jsumpter415/cachesurgeon.git
cachesurgeon start --port 8787
export ANTHROPIC_BASE_URL="http://127.0.0.1:8787"
```

- GitHub: https://github.com/jsumpter415/cachesurgeon
- Live interactive scalpel demo & calculator: https://cachesurgeon.com
```

---

## 4. X / Twitter Launch Thread (5 Posts)

**Post 1 (Hook):**
```text
Your coding agents are probably bleeding 90% of their prompt cache on every turn—and passive LLM proxies just watch it happen.

Today I'm open-sourcing CacheSurgeon: an active local gateway that heals broken prefixes, vaults leaked secrets, and blocks rogue tool calls in flight (~2ms overhead).

🧵👇 https://cachesurgeon.com
```

**Post 2 (The Root Cause):**
```text
Why do agent prompt caches silently miss?

• Tool schemas serialize in slightly different key/array orders
• Per-second timestamps sit inside system prompts & old turns
• Missing Anthropic `cache_control` breakpoints

CacheSurgeon fixes all three in flight. On local MLX/Ollama, our cache hit rate jumped 0% → 98.7%.
```

**Post 3 (Security & Guardrails):**
```text
Cost is only half the problem when autonomous agents run unsupervised.

CacheSurgeon also enforces 3 guardrails at the proxy boundary:
1. Reversible Secret & PII Vault (scrubs .env keys before cloud egress, re-hydrates across split SSE chunks)
2. Pre-Execution Tool/MCP Firewall (blocks `rm -rf`, `DROP TABLE`, `git push --force`)
3. Runaway-Loop Circuit Breaker + hard USD caps
```

**Post 4 (30-Second Quickstart):**
```text
One env var. Works with Codex, Claude Code, Cursor, OpenHands, and local Ollama. Zero token markup. Zero telemetry leaves your machine.

pip install git+https://github.com/jsumpter415/cachesurgeon.git
cachesurgeon start --port 8787
export OPENAI_BASE_URL="http://127.0.0.1:8787/v1"

GitHub (MIT): https://github.com/jsumpter415/cachesurgeon
```

**Post 5 (Companion Plugin Bonus):**
```text
Bonus: I also open-sourced our companion forensic debugging plugin — Product Behavior Investigator (v1.1.0) — with deterministic trace correlation + a 5-tier blind evaluation harness.

Run it through CacheSurgeon for long multi-turn root-cause investigations at a fraction of the token cost:
https://github.com/jsumpter415/product-behavior-investigator
```

---

## 5. LinkedIn (Engineering Leaders / CTOs / FinOps)

```text
Most teams adopting AI coding agents (Claude Code, Codex, Cursor, OpenHands) hit the same three surprises within 30 days:

1. Prompt cache hit rates collapse silently because tool schemas and timestamps shift between turns—multiplying input token bills by up to 10×.
2. Developers accidentally paste `.env` secrets or customer PII into agent context windows.
3. One stuck retry loop or rogue MCP tool call burns through budget—or worse, runs a destructive command.

Today I'm releasing **CacheSurgeon** (MIT open-core)—an active, self-hosted AI agent cost, cache, and security control plane that runs locally or inside your VPC with ~2ms overhead:

• Active Prefix-Cache Surgeon + side-by-side Prefix X-Ray diff
• Cache TTL Session Metadata Tracking (observe-only in v0.1.0—no idle checks or background pings)
• Reversible Secret & PII Egress Vault (works across streaming SSE chunks)
• Pre-Execution Tool-Call & MCP Firewall
• Runaway-Loop Circuit Breaker + Printable Executive ROI & Security Receipts
• Air-gapped Ed25519 licensing (flat monthly pricing—zero token markup, zero phone-home DRM)

Try the interactive surgical diff & team bleed calculator at https://cachesurgeon.com
Open-source repo (MIT): https://github.com/jsumpter415/cachesurgeon

#AI #DeveloperTools #FinOps #LLM #Security #OpenSource
```

---

## 6. Product Hunt Submission Copy

- **Name:** `CacheSurgeon`
- **Tagline (59 chars):** `Stop paying 10× for broken AI agent prompt caches & loops.`
- **URL:** `https://cachesurgeon.com`
- **Topics:** `Developer Tools`, `Artificial Intelligence`, `Open Source`, `Security`, `Productivity`
- **Short Description:**
  > CacheSurgeon is an open-core local & on-prem gateway for Codex, Claude Code, Cursor, and Ollama agents. Unlike passive LLM loggers, it operates in flight (~2ms overhead) to heal broken prompt caches, track TTL window metadata, vault leaked secrets reversibly across SSE streams, block destructive tool calls, and halt runaway loops.

---

## 7. Dev Discord / Slack Communities (Short Drop)

*Great for `#showcase` channels in Ollama, Anthropic/Claude, AI Engineer, LocalLLaMA, and Cursor Discords:*

```text
Hey everyone! Just open-sourced **CacheSurgeon** (MIT) — a drop-in local proxy (`OPENAI_BASE_URL` / `ANTHROPIC_BASE_URL`) that fixes broken AI agent prompt caches in flight (sorted tool schemas, timestamp relocation, Anthropic `cache_control`) + reversible `.env` secret vaulting + pre-execution `rm -rf`/`DROP TABLE` tool firewall + runaway loop breaker (~2ms overhead).

Live interactive diff & bleed calculator: https://cachesurgeon.com
GitHub: https://github.com/jsumpter415/cachesurgeon
Would love feedback if you try it with your agents!
```

---

## 8. Recommended Launch Order (Maximum Momentum)
1. **Done:** Official GitHub Releases published (`cachesurgeon v0.1.0` & `product-behavior-investigator v1.1.0`) + live site & Stripe checkout verified.
2. **Morning (8:30–9:30 AM ET, Tue–Thu):** Submit **Show HN** + immediately post the Maker Comment.
3. **15 minutes later:** Publish the **X / Twitter thread** and **`r/LocalLLaMA`** post (include a quick screenshot of the Cockpit Prefix X-Ray or https://cachesurgeon.com live scalpel!).
4. **Same afternoon:** Post to **LinkedIn** and 2–3 relevant **Discord `#showcase`** channels.
5. **Next day:** Post to **`r/ClaudeAI`** and schedule **Product Hunt** for a Tuesday/Wednesday 12:01 AM PT launch.
