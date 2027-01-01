// Copyright 2027 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Stripe intake: for a webhook endpoint (an event destination with the
//! snapshot payload) of a Stripe account. Stripe signs each delivery in
//! `Stripe-Signature` ([`auth`]); the intake takes only a few event types (a
//! failed payment, an invoice that could not be paid, a dispute, an early
//! fraud warning, a subscription's changes) and writes one event for each.
//! The event's payload is the Stripe event exactly as Stripe sent it, for
//! the routes' tools and workflows to read; the intake only names the event.
//! The Stripe event's `id` keeps a delivery sent twice from firing twice.
//! Any other type is accepted and writes nothing; a registration may take
//! live mode events only.
//!
//! Stripe's documentation:
//! - <https://docs.stripe.com/webhooks.md>: creating the event destination,
//!   the signature, duplicate events, rolling secrets.
//! - <https://docs.stripe.com/api/events/object.md>: the event; and
//!   <https://docs.stripe.com/api/events/types.md>: the types taken here.

mod auth;

use mesher_intake_sdk::{EventOut, HandleInput, Input, Manifest, Output, svg_icon};
use serde_json::Value;

/// The Stripe event types the intake takes: the type, the event it writes,
/// and the event's description.
const EVENTS: [(&str, &str, &str); 10] = [
    (
        "payment_intent.payment_failed",
        "payment.failed",
        "A payment failed",
    ),
    (
        "invoice.payment_failed",
        "invoice.payment_failed",
        "An invoice payment attempt failed",
    ),
    (
        "invoice.payment_action_required",
        "invoice.payment_action_required",
        "An invoice payment needs the customer to act",
    ),
    (
        "charge.dispute.created",
        "dispute.created",
        "A customer disputed a charge",
    ),
    (
        "charge.dispute.closed",
        "dispute.closed",
        "A dispute was closed: won, lost or warning closed",
    ),
    (
        "radar.early_fraud_warning.created",
        "fraud_warning.created",
        "An early fraud warning was raised on a charge",
    ),
    (
        "customer.subscription.created",
        "subscription.created",
        "A subscription was created",
    ),
    (
        "customer.subscription.updated",
        "subscription.updated",
        "A subscription changed: plan, status, cancellation",
    ),
    (
        "customer.subscription.deleted",
        "subscription.canceled",
        "A subscription ended",
    ),
    (
        "customer.subscription.trial_will_end",
        "subscription.trial_ending",
        "A subscription's trial ends in three days, or ended early",
    ),
];

/// What the intake is.
#[must_use]
pub fn manifest() -> Manifest {
    let mut manifest = Manifest::new("stripe", env!("CARGO_PKG_VERSION"))
        .description(
            "Failed payments and invoices, disputes, early fraud warnings, subscription changes. \
             Checks Stripe-Signature.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string(
                "secret",
                "Signing secret (whsec_…) of the webhook endpoint, an event destination with the Snapshot payload",
            )
            .secret()
            .required(),
        )
        .input(Input::boolean(
            "liveOnly",
            "Live mode events only (no sandbox or test mode events)",
        ));
    for (_, name, description) in EVENTS {
        manifest = manifest.event(name, description);
    }
    manifest
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let secret = input.input_str("secret").unwrap_or_default();
    if let Err(why) = auth::check(secret, &input.request, &input.now) {
        return Output::reject(why);
    }
    let Ok(body) = serde_json::from_slice::<Value>(&input.request.body) else {
        return Output::reject("the body is not JSON");
    };
    if text(&body, &["object"]) != "event" {
        return Output::reject(
            "not a snapshot event: give the event destination the Snapshot payload, not Thin",
        );
    }
    let kind = text(&body, &["type"]);
    let Some(&(_, name, _)) = EVENTS.iter().find(|(stripe, _, _)| *stripe == kind) else {
        return Output::accept(Vec::new());
    };
    let live = body.get("livemode").and_then(Value::as_bool) == Some(true);
    let live_only = input.inputs.get("liveOnly").and_then(Value::as_bool) == Some(true);
    if live_only && !live {
        return Output::accept(Vec::new());
    }
    let id = text(&body, &["id"]).to_owned();
    let event = EventOut::new(name, body);
    Output::accept(vec![if id.is_empty() {
        event
    } else {
        event.dedup_key(id)
    }])
}

/// The string at `path` in `value`; empty when missing or not a string.
fn text<'a>(value: &'a Value, path: &[&str]) -> &'a str {
    path.iter()
        .try_fold(value, |value, key| value.get(key))
        .and_then(Value::as_str)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests;
