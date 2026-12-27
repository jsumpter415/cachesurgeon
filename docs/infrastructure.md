# CacheSurgeon — Infrastructure, Domain & Billing Reference

_Historical snapshot captured on 2026-11-29. The configuration and version numbers below describe that snapshot unless dated otherwise._

**Migration update on 2026-12-23.** The hosted gateway moved from Render to **Railway** (`https://cachesurgeon-gateway-production.up.railway.app`, service `cachesurgeon-gateway`, persistent `/data` volume, `RAILWAY_RUN_UID=0`). The Cloudflare Worker `cachesurgeon-api-proxy` (`https://api.cachesurgeon.com`) now proxies to Railway, and Stripe webhook `we_1UgwSi4bzB59ENlN3GQSOPCx` now targets `https://api.cachesurgeon.com/api/webhooks/billing` with `checkout.session.completed`, `checkout.session.async_payment_succeeded`, and `invoice.paid`. `Dockerfile` omits `VOLUME ["/data"]` for Railway Volumes compatibility.

**Version check on 2026-12-21.** [GitHub releases](https://github.com/jsumpter415/cachesurgeon/releases) and [PyPI](https://pypi.org/project/cachesurgeon/) listed 0.4.0. The [hosted gateway](https://api.cachesurgeon.com/api/health) reported 0.3.2. Check the deployed version separately before relying on billing fixes. A published package does not establish which version serves a webhook.

**Version check on 2026-12-23.** GitHub Releases (`v0.5.1`), [PyPI](https://pypi.org/project/cachesurgeon/) (`cachesurgeon==0.5.1`), and the [hosted gateway](https://api.cachesurgeon.com/api/health) (`version: 0.5.1`) are all aligned on `0.5.1`.

**Release target on 2026-12-27.** Updating GitHub Releases (`v0.5.2`), [PyPI](https://pypi.org/project/cachesurgeon/) (`cachesurgeon==0.5.2`), and the [hosted gateway](https://api.cachesurgeon.com/api/health) (`version: 0.5.2`) for the Dec 14–26 Issue Radar hardening release.

---

## 1. GitHub Repository & GitHub Pages (`https://cachesurgeon.com`)

- **Repository**: `https://github.com/jsumpter415/cachesurgeon` (public, MIT License)
- **Default branch**: `main` (latest commit `46bb47f`)
- **Latest release**: `v0.1.0` (`https://github.com/jsumpter415/cachesurgeon/releases/tag/v0.1.0`, published 2026-11-29)
- **GitHub Actions Workflows**:
  - `.github/workflows/ci.yml` — Python 3.11 & 3.12 test suite + CLI checks
  - `.github/workflows/pages.yml` — deploys `site/` to GitHub Pages
- **GitHub Pages**:
  - Custom domain: `cachesurgeon.com` (`www.cachesurgeon.com` also covered)
  - HTTPS enforced: `true` (certificate approved, expires `2027-02-26`)
  - Build type: `workflow`

---

## 2. Cloudflare DNS (`cachesurgeon.com`)

- **Account**: `Jsumpter415@gmail.com's Account` (`ba6a461561654249a56c415b9b1353b1`)
- **Zone ID**: `574921549d1901ac932cdaf6fee07490` (Status: `active`)
- **Nameservers**: `dayana.ns.cloudflare.com`, `quentin.ns.cloudflare.com`
- **Email Routing**: `unconfigured` / disabled (outbound license email handled by Resend)

### Active DNS Records

| Type | Name | Target / Content | Proxied | TTL | Purpose |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `A` | `cachesurgeon.com` | `185.199.108.153` | No | Auto | GitHub Pages apex |
| `A` | `cachesurgeon.com` | `185.199.109.153` | No | Auto | GitHub Pages apex |
| `A` | `cachesurgeon.com` | `185.199.110.153` | No | Auto | GitHub Pages apex |
| `A` | `cachesurgeon.com` | `185.199.111.153` | No | Auto | GitHub Pages apex |
| `CNAME` | `www.cachesurgeon.com` | `jsumpter415.github.io` | No | Auto | GitHub Pages `www` |
| `Worker` | `api.cachesurgeon.com` | `cachesurgeon-api-proxy` (Custom Domain) | Yes (Edge) | Auto | Proxies to `https://cachesurgeon-gateway-production.up.railway.app` |
| `CNAME` | `send.cachesurgeon.com` | `send.forge.rmta.net` | No | 3600 | Resend outbound mail |
| `CNAME` | `rsend.cachesurgeon.com` | `rsend.forge.rmta.net` | No | 3600 | Resend return path |
| `TXT` | `resend._domainkey.cachesurgeon.com` | DKIM public key (`p=MIGfMA...`) | No | 3600 | Resend DKIM signing |
| `TXT` | `_dmarc.cachesurgeon.com` | `v=DMARC1; p=none;` | No | Auto | DMARC policy |

> **Resolved (2026-11-30)**: Replaced the raw `CNAME api.cachesurgeon.com -> cachesurgeon-gateway.onrender.com` (which triggered Cloudflare Error 1000) with the Cloudflare Worker `cachesurgeon-api-proxy` (source in `workers/api-proxy/`) attached via Workers Custom Domain (`cert_id: 754090ca-eab6-49ee-8c1a-905d9b717dc6`). Both `GET https://api.cachesurgeon.com/api/health` (`HTTP 200`) and `POST https://api.cachesurgeon.com/api/webhooks/billing` (unsigned probe → `HTTP 401` HMAC check) are verified live.

---

## 3. Hosted Gateway & Billing Webhook (Railway)

- **Service**: `cachesurgeon-gateway` (Docker runtime, Hobby plan, persistent volume at `/data`, `RAILWAY_RUN_UID=0`)
- **Live Railway URL**: `https://cachesurgeon-gateway-production.up.railway.app`
- **Public Edge URL**: `https://api.cachesurgeon.com` (via Cloudflare Worker `cachesurgeon-api-proxy`)
- **Health check**: `GET /api/health` → `200 OK` (`version: 0.5.2`)
- **Stripe Billing Webhook Target**: `https://api.cachesurgeon.com/api/webhooks/billing`
- **Environment variables** (see `.env.example` for full list; values stored in Railway Variables):
  - `CACHESURGEON_DATA_DIR=/data`
  - `CACHESURGEON_ORG_NAME=CacheSurgeon Production`
  - `CACHESURGEON_ADMIN_TOKEN` (auto-generated)
  - `CACHESURGEON_WEBHOOK_SECRET`, `CACHESURGEON_VENDOR_PRIVATE_KEY_B64`
  - `CACHESURGEON_RESEND_API_KEY`, `CACHESURGEON_EMAIL_FROM`, `CACHESURGEON_OWNER_EMAIL`, `CACHESURGEON_BILLING_PORTAL_URL`

---

## 4. Stripe Live Billing (`CacheSurgeon`)

- **Account**: `CacheSurgeon` (`acct_1UgwCR4bzB59ENlN`, `livemode: true`)
- **Billing Portal Login URL**: `https://billing.stripe.com/p/login/7sYfZa8ZcfcRbQFcd08bS00` (config `bpc_1Ugwrg4bzB59ENlNP9MGppkB`)

### Products & Prices

| Product | Product ID | Lookup Key | Price ID | Amount | Interval | Seats | Valid Days |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **CacheSurgeon Pro Solo** | `prod_ViN85DabDySuLu` | `cachesurgeon_pro_monthly` | `price_1UgwOh4bzB59ENlNn2tE6wAv` | $49.00 | Month | 1 | 35 |
| **CacheSurgeon Pro Solo** | `prod_ViN85DabDySuLu` | `cachesurgeon_pro_annual` | `price_1UgwOm4bzB59ENlNwpJrLxwB` | $468.00 ($39/mo) | Year | 1 | 370 |
| **CacheSurgeon Team / On-Prem** | `prod_ViN8mGDJbM4x3i` | `cachesurgeon_team_monthly` | `price_1UgwOr4bzB59ENlNYb8b6U9L` | $299.00 | Month | 25 | 35 |
| **CacheSurgeon Team / On-Prem** | `prod_ViN8mGDJbM4x3i` | `cachesurgeon_team_annual` | `price_1UgwOy4bzB59ENlNK0lS6rU3` | $2,868.00 ($239/mo) | Year | 25 | 370 |

### Live Payment Links

| Plan | Payment Link ID | URL |
| :--- | :--- | :--- |
| Pro Solo Monthly | `plink_1UgwPH4bzB59ENlNqx0I47I3` | https://buy.stripe.com/7sYfZa8ZcfcRbQFcd08bS00 |
| Pro Solo Annual | `plink_1UgwPN4bzB59ENlNhWhalSAz` | https://buy.stripe.com/fZu6oAcbo7Kp5sh3Gu8bS01 |
| Team / On-Prem Monthly | `plink_1UgwPU4bzB59ENlNniP2CHie` | https://buy.stripe.com/3cI5kwejw7KpbQF6SG8bS02 |
| Team / On-Prem Annual | `plink_1UgwPa4bzB59ENlNCU2o7vFj` | https://buy.stripe.com/7sYeV61wK6Gl7Ap90O8bS03 |

### Webhook Endpoint

- **ID**: `we_1UgwSi4bzB59ENlN3GQSOPCx` (Status: `enabled`)
- **URL**: `https://api.cachesurgeon.com/api/webhooks/billing`
- **Events**: `checkout.session.completed`, `checkout.session.async_payment_succeeded`, `invoice.paid`

---

## 5. Companion & Distribution Checklist

- **PyPI**: `cachesurgeon==0.5.2` published via GitHub Actions OIDC Trusted Publishing (`.github/workflows/publish.yml`). Install via `pip install cachesurgeon`.
- **Linear**: No CacheSurgeon project/issues created yet.
- **Google Drive**: No CacheSurgeon files found.
- **Product Hunt**: MCP connection currently unauthorized — reconnect in Plugins Manager if you want to manage launches from here.
- **Companion Repo**: `https://github.com/jsumpter415/product-behavior-investigator` (mentioned in `docs/launch_kit.md`).
