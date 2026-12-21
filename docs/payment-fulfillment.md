# Payment fulfillment and isolated verification

## Delivery contract

Stripe Checkout issues a license only when `payment_status` is `paid` or
`no_payment_required`. The latter preserves valid zero-cost subscriptions and
discounts. Missing, unknown, and unpaid statuses are acknowledged without issuing
a license. `checkout.session.async_payment_succeeded` requires `paid` and shares
the Checkout Session fulfillment identity with `checkout.session.completed`.

Initial `invoice.paid` events with `billing_reason=subscription_create` retain
the existing skip behavior. Renewal invoices retain subscription metadata parsing,
including the newer `parent.subscription_details.metadata` shape. Stripe must
deliver snapshot events, not thin `v1.*` notifications, to this handler.

A paid `subscription_update` invoice with explicit zeros for `total`,
`amount_due` and `amount_paid` is an adjustment. It gets HTTP 200 without
a new key or email. This includes a free mid-cycle tier switch. Review any
required entitlement change separately. Paid plan changes, updates funded
by account credit with a nonzero total, and fully discounted
`subscription_cycle` renewals remain eligible.

Set `tier`, `seats` and `valid_days` on the Checkout Session and subscription.
For example, monthly Team uses `team`, `25` and `35`. Stripe subscription
checkouts and renewal invoices with missing, conflicting or invalid plan
metadata return HTTP 422 before issuance. Pro allows one seat and Team
allows up to 25. Enterprise supports a custom positive seat count. Reconcile the paid order against the purchase record.
Correcting a Payment Link does not rewrite a past event snapshot.

Live Stripe orders require a buyer email and a production sender. An owner-only
route or Resend test sender returns HTTP 503. Sandbox events can still use an
owner alert. The optional owner BCC on a production sender includes the buyer's
full key. Leave `CACHESURGEON_OWNER_EMAIL` empty when no copy is required.

Before delivery, SQLite atomically retains one issued-license audit row and an
encrypted fulfillment payload. It snapshots the license and non-secret delivery
settings so a retry after a restart sends the same content. The vendor signing key
derives a domain-separated encryption key; the private key and Resend API key are
not written into the outbox. Preserve the original vendor key until pending
fulfillments have drained or been migrated before a key rotation.

A 60-second recoverable claim serializes delivery across runtimes sharing the
SQLite database. Resend requests use a stable `Idempotency-Key` for each Checkout
Session or invoice. The handler marks delivery complete only after Resend accepts
the email and SQLite records success. Failed or unconfigured delivery and active
claims return HTTP 503 so Stripe can retry. Ignored and delivered events return
HTTP 200. Provider acceptance is not proof of inbox delivery.

This uses the existing persistent disk and Stripe retries instead of adding a new
queue service. Simply removing an event claim on failure would lose the original
license and would not address a crash after provider acceptance.

## Recovery limits

- Before upgrading, review outstanding deliveries against Stripe. Reconcile
  previously queued zero-total adjustments and owner-only live deliveries.
  The new handler ignores those adjustments on replay, and a frozen owner-only
  payload cannot be retried as a buyer delivery. A live retry with a different
  buyer, tier, seat count or lifetime returns HTTP 503 for reconciliation.
  Preserve the audit history.

- Resend retains idempotency keys for 24 hours. After an uncertain delivery older
  than that, reconcile Resend records before resending. Automatic retries after
  that window can produce another email containing the same license. This is not
  an unlimited exactly-once email guarantee.
- Events processed by the older handler remain deduplicated. Its audit records
  cannot establish whether their emails succeeded, so historical missed deliveries
  need explicit reconciliation rather than automatic reissuance.
- Pending delivery settings are frozen for request consistency. Correcting a bad
  sender or recipient on an already prepared fulfillment requires reconciliation;
  changing environment variables alone does not rewrite an in-flight request.
- Generic non-Stripe webhooks without event IDs retain their previous behavior;
  reliable retry deduplication requires a stable event ID.
- Backup the persistent SQLite database before deployment. The migration is an
  additive `billing_fulfillments` table; existing audit data is retained.

## Automated verification

Run with the repository virtual environment:

```sh
.venv/bin/python -m pytest tests/test_billing_fulfillment.py tests/test_production_hardening.py -q
.venv/bin/python -m pytest -q
git diff --check
```

The regression coverage checks unconfirmed payments, all four plan combinations,
license activation, stable retries after restart, simultaneous deliveries, lease
recovery, a lost provider response, a crash after provider acceptance, legacy event
deduplication, renewal metadata, and the generic billing path. Email-provider calls
are mocked; these tests do not verify actual mail delivery.

## Hosted Stripe test observed on November 30, 2026

A test-only Pro Solo monthly product and Payment Link were created in the existing
account's test environment. Stripe's test card `4242` completed the simulated $49
subscription. No real money was charged.

- Test payment link: `plink_1UhQ4p4bzB59ENlNqKPIoQCH`
- Snapshot event: `evt_1UhQ6G4bzB59ENlNe6FJa2xF`
- Checkout Session: `cs_test_a0AKLLLsJT4ngCKYlN3a1Nxrpc1uJuqyHnGhc0EggzCEt2YwvL75L2XZQ6`
- Observed payment status: `paid`
- Observed metadata: `tier=pro`, `seats=1`, `valid_days=35`

`tests/fixtures/stripe_checkout_completed.json` preserves the relevant subset of
that snapshot. Its regression signs the captured event with a local test secret,
replays it through the normal webhook route, verifies the license, checks the
mocked email payload, activates the app, and checks duplicate suppression. This
is a captured-event replay, not observed Stripe-to-server delivery.

The hosted test checkout also displayed the saved CacheSurgeon terms and privacy
URLs. Antigravity review was attempted, but its app reported insufficient AI
credits and disabled Send. A review request was left drafted; no review result
was obtained.

## Connected test webhook and real email verification

On November 30, 2026, the user authorized a temporary isolated webhook and supplied
the sender for a real test email to their own account. The callback was connected
through a temporary Cloudflare tunnel to the patched handler, using a throwaway
vendor key and a separate SQLite database. Only `POST /api/webhooks/billing` was
exposed. Probes confirmed that app/admin/proxy paths returned 404 and unsigned
callbacks returned 401. The wrapper rejected live-mode events and unexpected
Checkout Payment Links.

- Temporary Stripe test destination: `we_1UhQOo4bzB59ENlN8WK0rv0H`
- Checkout snapshot event: `evt_1UhQQ34bzB59ENlN05EKhSeE`
- Checkout Session: `cs_test_a0NiiErwjWKQAvyuXXQABzh9lB3ADDyXxhSaNkQrvBeI0A7Mb0M5GJnlX1`
- Initial invoice event: `evt_1UhQQ34bzB59ENlNWuqGfAVM`
- Resend message: `01a22bad-f3ee-760d-9435-63a2e0a8846a`

The hosted $49 test subscription completed without a real charge. Stripe delivered
the signed checkout event through the tunnel. The handler's initial invoice skip
returned 200. An intentionally held email returned 503 for checkout fulfillment;
Stripe automatically retried and received another 503. The original license and
email request remained unchanged.

The local environment had no Resend API key. A test-only transport adapter captured
the actual `send_license_email` HTTP request and submitted its unchanged sender,
recipient, subject, text, HTML and idempotency key through the connected Resend
service. After Resend accepted that request, its message ID was made available to
the adapter. A manual redelivery from Stripe then returned 200 and completed the
pending fulfillment. A further Stripe redelivery returned 200 with
`provisioned=false, duplicate=true`, without another send or audit row.

Resend reported `delivered`, and the user independently confirmed receiving the
email. The retained, emailed key passed Ed25519 verification and activated the
isolated app via `/api/license` with HTTP 200: Pro, one seat, 35 days. SQLite held
one issued-license row and a `sent` fulfillment.

The temporary Stripe destination was disabled at 4:00 AM EST. The Cloudflare tunnel
and both local listeners were stopped at 4:01 AM EST. The destination was retained
disabled for delivery-history review. No production backend or production Stripe
configuration was changed.

This verifies the connected test journey with a real Stripe signature and real
email receipt, including recovery and deduplication. It does not verify a deployed
server's direct Resend HTTP transport or production credentials: the local adapter
deliberately used the connected service instead. The emailed key uses a throwaway
verification key and is not a production license.

## Further rollout verification

Use an isolated test server, throwaway vendor key, separate database, and explicit
test email recipient. Connect Stripe test events using an authenticated Stripe CLI
listener or an approved temporary tunnel restricted to `/api/webhooks/billing`.
Use the listener/destination signing secret, never the production secret. Observe
the actual Stripe delivery, provider message ID, inbox delivery and license
activation. Redeliver the same event and confirm one audit row and no extra email.

Before production rollout, separately authorize deployment and any live Stripe
configuration changes. Subscribe the destination to
`checkout.session.async_payment_succeeded` before enabling delayed payment methods.
Check that Payment Links set metadata on both Checkout Sessions and subscriptions;
Payment Link metadata alone does not establish renewal metadata propagation.
The connected Pro test above used the monthly plan. A separate December 21,
2026 Team sandbox check observed a $299 checkout and one accelerated, manually
paid $299 renewal. Disposable licenses received via a test email adapter
activated for 25 seats and 35 days. This check did not exercise automatic
collection or production Resend delivery. The end-of-period cancellation was
scheduled. Offline keys retain their signed expiry independently of billing.

References:

- [Stripe fulfillment contract](https://docs.stripe.com/checkout/fulfillment)
- [Resend idempotency retention](https://resend.com/docs/dashboard/emails/idempotency-keys)
