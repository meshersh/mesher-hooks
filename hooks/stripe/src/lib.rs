// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Stripe hook: for a webhook endpoint (an event destination with the
//! snapshot payload) of a Stripe account. Stripe signs each delivery in
//! `Stripe-Signature` ([`auth`]); the hook takes only a few event types (a
//! failed payment, an invoice that could not be paid, a dispute, an early
//! fraud warning, a subscription's changes) and writes one event for each.
//! The event's payload is the Stripe event exactly as Stripe sent it, for
//! the routes' tools and workflows to read; the hook only names the event
//! and gives it a subject that says what happened. The Stripe event's `id`
//! keeps a delivery sent twice from firing twice. Any other type is accepted and
//! writes nothing; a registration may take live mode events only.
//!
//! Stripe's documentation:
//! - <https://docs.stripe.com/webhooks.md>: creating the event destination,
//!   the signature, duplicate events, rolling secrets.
//! - <https://docs.stripe.com/api/events/object.md>: the event; and
//!   <https://docs.stripe.com/api/events/types.md>: the types taken here.
//! - The objects they carry: <https://docs.stripe.com/api/payment_intents/object.md>,
//!   <https://docs.stripe.com/api/invoices/object.md>,
//!   <https://docs.stripe.com/api/disputes/object.md>,
//!   <https://docs.stripe.com/api/radar/early_fraud_warnings/object.md>,
//!   <https://docs.stripe.com/api/subscriptions/object.md>.
//! - <https://docs.stripe.com/currencies.md>: amounts in minor units.

mod auth;

use mesher_hook_sdk::{EventOut, HandleInput, Input, Manifest, Output, svg_icon};
use serde_json::Value;

/// The Stripe event types the hook takes: the type, the event it writes,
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

/// The zero-decimal currencies of <https://docs.stripe.com/currencies.md>:
/// their amounts are not in hundredths. Every other currency is two-decimal
/// ("unless otherwise specified"); UGX, which the list names too, is a
/// special case written with two decimals, as are ISK, HUF and TWD.
const ZERO_DECIMAL: [&str; 15] = [
    "bif", "clp", "djf", "gnf", "jpy", "kmf", "krw", "mga", "pyg", "rwf", "vnd", "vuv", "xaf",
    "xof", "xpf",
];

/// What the hook is.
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
    let object = body.pointer("/data/object").unwrap_or(&Value::Null);
    let subject = match kind {
        "payment_intent.payment_failed" => payment_failed(object),
        "invoice.payment_failed" => invoice(object, "payment failed"),
        "invoice.payment_action_required" => invoice(object, "payment needs the customer to act"),
        "charge.dispute.created" | "charge.dispute.closed" => dispute(object, kind),
        "radar.early_fraud_warning.created" => fraud_warning(object),
        _ => subscription(object, kind, body.pointer("/data/previous_attributes")),
    };
    let id = text(&body, &["id"]).to_owned();
    let event = EventOut::new(name, body).subject(&subject);
    Output::accept(vec![if id.is_empty() {
        event
    } else {
        event.dedup_key(id)
    }])
}

/// The subject of `payment_intent.payment_failed`.
fn payment_failed(intent: &Value) -> String {
    join(
        "Stripe payment failed",
        &[
            &money(intent, "amount"),
            text(intent, &["last_payment_error", "message"]),
        ],
    )
}

/// The subject of `invoice.payment_failed` and
/// `invoice.payment_action_required`: the invoice's payment `verb`.
fn invoice(invoice: &Value, verb: &str) -> String {
    let number = match text(invoice, &["number"]) {
        "" => text(invoice, &["id"]),
        number => number,
    };
    let customer = first(&[
        text(invoice, &["customer_name"]),
        text(invoice, &["customer_email"]),
        text(invoice, &["customer"]),
    ]);
    join(
        &format!("Stripe invoice {number} {verb}"),
        &[customer, &money(invoice, "amount_due")],
    )
}

/// The subject of `charge.dispute.created` and `charge.dispute.closed`.
fn dispute(dispute: &Value, kind: &str) -> String {
    let parts = [&money(dispute, "amount"), text(dispute, &["reason"])];
    if kind == "charge.dispute.created" {
        join("Stripe dispute opened", &parts)
    } else {
        let status = text(dispute, &["status"]);
        join(&format!("Stripe dispute closed ({status})"), &parts)
    }
}

/// The subject of `radar.early_fraud_warning.created`.
fn fraud_warning(warning: &Value) -> String {
    join(
        "Stripe early fraud warning",
        &[text(warning, &["fraud_type"]), text(warning, &["charge"])],
    )
}

/// The subject of the `customer.subscription.*` types.
fn subscription(subscription: &Value, kind: &str, previous: Option<&Value>) -> String {
    let id = text(subscription, &["id"]);
    let status = text(subscription, &["status"]);
    let was = previous.map_or("", |previous| text(previous, &["status"]));
    let mut changed: Vec<&str> = previous
        .and_then(Value::as_object)
        .map_or_default(|fields| fields.keys().map(String::as_str).collect());
    changed.sort_unstable();
    let changed = changed.join(", ");
    // The id last: a subject is cut at 76 characters.
    match kind {
        "customer.subscription.created" => format!("Stripe subscription created ({status}): {id}"),
        "customer.subscription.updated" if !was.is_empty() && was != status => {
            format!("Stripe subscription now {status} (was {was}): {id}")
        }
        "customer.subscription.updated" if !changed.is_empty() => {
            format!("Stripe subscription updated ({changed}): {id}")
        }
        "customer.subscription.updated" => format!("Stripe subscription updated: {id}"),
        "customer.subscription.deleted" => format!("Stripe subscription ended ({status}): {id}"),
        _ => match time(subscription, "trial_end").as_str() {
            "" => format!("Stripe subscription trial ending: {id}"),
            end => format!("Stripe subscription trial ends {end}: {id}"),
        },
    }
}

/// The string at `path` in `value`; empty when missing or not a string.
fn text<'a>(value: &'a Value, path: &[&str]) -> &'a str {
    path.iter()
        .try_fold(value, |value, key| value.get(key))
        .and_then(Value::as_str)
        .unwrap_or_default()
}

/// The Unix time `key` of `value` in UTC; empty when it is not one.
fn time(value: &Value, key: &str) -> String {
    value
        .get(key)
        .and_then(Value::as_i64)
        .map_or_default(auth::utc)
}

/// The amount `key` of `object` in its `currency`, as `20.00 USD` (`500 JPY`
/// for a zero-decimal currency); empty without an amount.
fn money(object: &Value, key: &str) -> String {
    let Some(amount) = object.get(key).and_then(Value::as_i64) else {
        return String::new();
    };
    let currency = text(object, &["currency"]);
    let code = currency.to_ascii_uppercase();
    if ZERO_DECIMAL.contains(&currency.to_ascii_lowercase().as_str()) {
        return format!("{amount} {code}").trim_end().to_owned();
    }
    let sign = if amount < 0 { "-" } else { "" };
    let (whole, cents) = (amount.unsigned_abs() / 100, amount.unsigned_abs() % 100);
    format!("{sign}{whole}.{cents:02} {code}")
        .trim_end()
        .to_owned()
}

/// `head`, then `: ` and the non-empty `parts` joined by `, `.
fn join(head: &str, parts: &[&str]) -> String {
    let parts: Vec<&str> = parts
        .iter()
        .copied()
        .filter(|part| !part.is_empty())
        .collect();
    if parts.is_empty() {
        head.to_owned()
    } else {
        format!("{head}: {}", parts.join(", "))
    }
}

/// The first of `texts` that is not empty, or empty.
fn first<'a>(texts: &[&'a str]) -> &'a str {
    texts
        .iter()
        .copied()
        .find(|text| !text.is_empty())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests;
