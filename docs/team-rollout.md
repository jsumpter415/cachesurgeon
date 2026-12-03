# 5-Minute Rollout Guide for a 20-Person Engineering Team

Deploy **CacheSurgeon `v0.3.0`** once in your VPC, Render, Fly.io, or internal Docker host—zero Postgres, zero Redis, zero external cloud phone-home—and protect your engineering team's OpenAI Chat Completions and Responses (`/v1/chat/completions`, `/v1/responses`), Anthropic Messages (`/v1/messages`), and `ollama:<model>` agent clients.

---

## 1. Start One Shared Container (2 Minutes)

Create a `.env` file on your internal gateway host:

```bash
CACHESURGEON_ORG_NAME="Acme Engineering"
CACHESURGEON_DATA_DIR=/data

# Required for shared deployments: protects /api/* controls & Cockpit
CACHESURGEON_ADMIN_TOKEN="$(openssl rand -hex 24)"

# Comma-separated gateway keys handed to developers (optional if VPC-isolated)
CACHESURGEON_PROXY_API_KEYS="cs-team-key-01,cs-team-key-02"

# Offline Ed25519 Team / On-Prem license key (25 seats, zero DRM phone-home)
CACHESURGEON_LICENSE_KEY="CS-TEAM-..."
```

Start the gateway:

```bash
docker compose up -d
```

Verify health:

```bash
curl -s http://127.0.0.1:8787/api/health
```

Put your internal reverse proxy (Caddy, Nginx, ALB, or Tailscale/Cloudflare Access) in front of `:8787` for TLS (e.g., `https://cachesurgeon.internal`).

---

## 2. Connect Each Developer in 30 Seconds

Each engineer adds 2 lines to `~/.zshrc` (or `~/.bashrc`):

```bash
# Anthropic Messages SDK / clients (POST /v1/messages and /v1/messages/count_tokens)
export ANTHROPIC_BASE_URL="https://cachesurgeon.internal"

# OpenAI Chat Completions & OpenAI-compatible Ollama (POST /v1/chat/completions or /v1/responses; use model="ollama:<tag>" for local Ollama)
export OPENAI_BASE_URL="https://cachesurgeon.internal/v1"
```

### Session Isolation & Conversation Labels (`v0.3.0+`)

- **Assign one gateway key per independent caller or team boundary:** In `v0.3.0+`, authenticated `CACHESURGEON_PROXY_API_KEYS` isolate vault maps, spend caps, loop history, and Sentinel provenance by gateway key—even if two callers reuse the same session label. *(In `v0.2.1` and earlier, session labels were flat across keys; upgrade to `v0.3.0+` for key-scoped isolation.)*
- **Generate one opaque label per conversation:** Pass `X-CacheSurgeon-Session: <opaque-id>` (or `X-Session-Id`) using a fresh random ID per unrelated task. Reuse that same label when one conversation intentionally spans OpenAI and Anthropic endpoints; mint a new label when starting unrelated work.
- **Minimal header examples:**
  ```bash
  # OpenAI (/v1/chat/completions or /v1/responses)
  curl -X POST https://cachesurgeon.internal/v1/chat/completions \
    -H "X-CacheSurgeon-Key: $CS_GATEWAY_KEY" \
    -H "X-CacheSurgeon-Session: conv-7f9a2c1e" \
    -H "X-CacheSurgeon-Seat: alex" \
    -H "X-CacheSurgeon-Repo: acme/checkout" \
    -H "Content-Type: application/json" -d '{ ... }'

  # Anthropic (/v1/messages)
  curl -X POST https://cachesurgeon.internal/v1/messages \
    -H "X-CacheSurgeon-Key: $CS_GATEWAY_KEY" \
    -H "X-CacheSurgeon-Session: conv-7f9a2c1e" \
    -H "X-CacheSurgeon-Seat: alex" \
    -H "X-CacheSurgeon-Repo: acme/checkout" \
    -H "Content-Type: application/json" -d '{ ... }'
  ```
- **Omitted labels, shared keys, and `payload.user`:**
  - If no session header is sent, CacheSurgeon falls back to the request body's `user` field. A static/reused `user` value merges those turns into one shared session under that gateway key.
  - If both session headers and `user` are omitted (or set to `default`), `v0.3.0+` assigns a private per-request anonymous ID for Secret Vault, Sentinel provenance, and loop evaluation (purged immediately when the response or stream completes), while cumulative USD spend remains capped under the gateway key's default budget (`<key-scope>:default`, or `default` on an unkeyed gateway). Unlabeled requests do **not** retain multi-turn loop or provenance continuity across turns.
  - Sharing one gateway key across multiple people pools their unlabeled spend budget (and any colliding labels). Give each developer or CI identity its own key.
- **Attribution-only headers:** `X-CacheSurgeon-Seat` and `X-CacheSurgeon-Repo` are **reporting and telemetry attribution fields only**—they do not isolate vault maps, budgets, or provenance.

### Preserve spend caps when upgrading an existing keyed gateway

Older ledgers record the caller's session label without the gateway key that owned the charge. After upgrade, a billable request for a label with unresolved historical charges receives HTTP 409 with code `legacy_spend_unassigned`. Other labels continue serving traffic.

On the gateway host, use the existing data directory, Sentinel node key, and configured proxy keys. List the pending rows and verify their owners against your team's records. Seat and repo values were supplied by clients. A shared label alone cannot establish ownership. Leave rows with unknown ownership pending.

```sh
cachesurgeon spend pending
# TEAM_OWNER_KEY is an environment variable populated from your secret manager.
cachesurgeon spend assign --session project-build --owner-key-env TEAM_OWNER_KEY --request-id 17 19
```

Assign each owner's request IDs separately. Each command is atomic and can be retried with the same IDs and owner. Once all charged rows for the label are assigned, the next request uses its owner's accumulated balance. An owner at the cap receives HTTP 429. The original ledger rows retain their session labels, charges, and timestamps.

### Enable Per-Seat & Per-Repo Attribution (Optional, Recommended)

To slice 30-day spend, cache hit rate, MCP Schema-Tax, and Sentinel security findings by developer and repository, configure your agent harness or wrapper to pass:

- `X-CacheSurgeon-Seat: <developer-handle>` (e.g., `alex`, `ci-runner`)
- `X-CacheSurgeon-Repo: <org/repo>` (e.g., `acme/checkout-service`)

---

## 3. What Runs Automatically for All 20 Seats

1. **Prefix-Cache Surgeon (`<2ms`):** Deterministically canonicalizes tool schemas, relocates volatile timestamps, and injects Anthropic `cache_control` breakpoints—cutting multi-turn coding-agent bills **40–87%**.
2. **SSE Streaming Tool-Call & Secret-Provenance Firewall:** Inspects both JSON and live streamed `tool_use` / `tool_calls` blocks (0ms added text TTFT), blocking destructive commands (`rm -rf`, `DROP TABLE`, `curl | bash`) and multi-turn/base64-encoded credential exfiltration.
3. **Per-Tool MCP Rug-Pull Guard:** Pins each MCP tool's SHA-256 fingerprint across all 20 seats. Harmless description tweaks are auto-re-pinned silently (zero alert fatigue); hidden prompt-injection overrides or cross-tool shadowing are quarantined and stripped before reaching the LLM.
4. **Zero-Plaintext Compliance:** Raw secrets are never written to SQLite. Run weekly audits and offline cryptographic verification right from the host:

```bash
cachesurgeon sentinel audit
cachesurgeon sentinel verify
cachesurgeon receipt --out monthly-roi.html
```
