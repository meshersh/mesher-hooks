# stripe

Events from a Stripe [webhook endpoint](https://docs.stripe.com/webhooks.md): failed payments and
invoice payments, disputes, early fraud warnings and subscription changes. Not every Stripe event:
only the types below. Each event's payload is the Stripe event as Stripe sent it.

Stripe signs each delivery in `Stripe-Signature`, and the intake checks it as
[Verify webhook signatures manually](https://docs.stripe.com/webhooks.md#verify-manually) says:

- From the header's comma-separated entries it keeps `t` (the timestamp) and every `v1`, and
  ignores the rest: the sandbox's `v0`, the unsigned debug entries `secret`, `destination` and
  `payload`, and any unknown entry, in any order.
- The signed payload is the timestamp, `.`, and the body as received.
- The hex HMAC-SHA256 of the signed payload under the signing secret (`whsec_…`) must equal one of
  the `v1` signatures, compared in constant time. While a secret is rolled, Stripe signs with each
  active secret, so either one works for up to 7 days.
- The timestamp must be within 5 minutes of the host's time, the default of Stripe's libraries.

## Set up

1. Register the intake with the endpoint's signing secret (step 4). Optionally take live mode events
   only (`liveOnly`).
2. In Stripe, open [Workbench › Webhooks](https://dashboard.stripe.com/webhooks) and select
   **Create an event destination**, for **Your account** (or **Connected accounts** on a Connect
   platform).
3. Choose the **Snapshot** payload (not Thin: a thin event carries no object, and the intake refuses
   it) and the API version `2025-03-31.basil` or later: from then on an invoice names its
   subscription under `parent` ([changelog](https://docs.stripe.com/changelog/basil/2025-03-31/adds-new-parent-field-to-invoicing-objects)),
   where the intake reads it. Select the event types below, then **Continue**, **Webhook endpoint**
   and **Continue** again, and give the intake's URL as **Endpoint URL**.
4. On the endpoint's page, select **Reveal secret** and copy the signing secret (`whsec_…`) into
   the intake.

## Events

| Stripe event type | Event |
| --- | --- |
| `payment_intent.payment_failed` | `payment.failed` |
| `invoice.payment_failed` | `invoice.payment_failed` |
| `invoice.payment_action_required` | `invoice.payment_action_required` |
| `charge.dispute.created` | `dispute.created` |
| `charge.dispute.closed` | `dispute.closed` |
| `radar.early_fraud_warning.created` | `fraud_warning.created` |
| `customer.subscription.created` | `subscription.created` |
| `customer.subscription.updated` | `subscription.updated` |
| `customer.subscription.deleted` | `subscription.canceled` |
| `customer.subscription.trial_will_end` | `subscription.trial_ending` |

The payload is the whole Stripe event: whether it is live or sandbox (`livemode`), the connected
account (`account`, Connect), its type and id, and its object under `data.object`. Any other type
is accepted and writes nothing. Stripe may deliver an event more than once: its `id` is the dedup
key.
