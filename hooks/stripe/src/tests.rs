// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

use mesher_hook_sdk::{Request, hmac_sha256_hex, subject};
use serde_json::{Map, json};

use super::*;

const SECRET: &str = "whsec_test_secret";
/// The signed timestamp of every test delivery, and the host's time.
const SIGNED: i64 = 1_700_000_000;
const NOW: &str = "2023-11-14T22:13:20Z";

/// The docs' example objects (`tests/fixtures/README.md`).
fn fixture(name: &str) -> Value {
    let text = match name {
        "event" => include_str!("../tests/fixtures/event.json"),
        "payment_intent" => include_str!("../tests/fixtures/payment_intent.json"),
        "invoice" => include_str!("../tests/fixtures/invoice.json"),
        "dispute" => include_str!("../tests/fixtures/dispute.json"),
        "subscription" => include_str!("../tests/fixtures/subscription.json"),
        _ => include_str!("../tests/fixtures/early_fraud_warning.json"),
    };
    serde_json::from_str(text).unwrap()
}

/// The docs' example event, of `kind`, carrying `object`.
fn stripe_event(kind: &str, object: Value) -> Value {
    let mut event = fixture("event");
    event["type"] = json!(kind);
    event["data"]["object"] = object;
    event
}

/// `object` with `changes` over its fields.
fn with(mut object: Value, changes: &Value) -> Value {
    for (key, value) in changes.as_object().unwrap() {
        object[key] = value.clone();
    }
    object
}

/// The `Stripe-Signature` Stripe sends for `body` at `timestamp` under
/// `secret`.
fn signature(secret: &str, timestamp: i64, body: &[u8]) -> String {
    let mut signed = format!("{timestamp}.").into_bytes();
    signed.extend_from_slice(body);
    hmac_sha256_hex(secret.as_bytes(), &signed)
}

/// A delivery of `body` with `header` as `Stripe-Signature` (none when
/// `None`), to a registration with the secret [`SECRET`] and `inputs`.
fn delivery(header: Option<&str>, body: &[u8], inputs: &Value) -> HandleInput {
    let mut all = Map::new();
    all.insert("secret".into(), json!(SECRET));
    all.extend(inputs.as_object().cloned().unwrap_or_default());
    HandleInput {
        abi_version: 1,
        registration_id: "r1".into(),
        request: Request {
            method: "POST".into(),
            path: "/".into(),
            headers: header
                .map(|header| ("stripe-signature".to_owned(), vec![header.to_owned()]))
                .into_iter()
                .collect(),
            body: body.to_vec(),
            ..Request::default()
        },
        inputs: all,
        now: NOW.into(),
    }
}

/// `body` signed as Stripe signs it, at [`SIGNED`].
fn signed(body: &[u8], inputs: &Value) -> HandleInput {
    let header = format!("t={SIGNED},v1={}", signature(SECRET, SIGNED, body));
    delivery(Some(&header), body, inputs)
}

/// What the hook makes of `event`, signed.
fn handled(event: &Value) -> Output {
    handle(&signed(&serde_json::to_vec(event).unwrap(), &json!({})))
}

/// The single event of an accepted request, which the manifest declares.
fn one(output: Output) -> EventOut {
    assert!(output.accept, "{output:?}");
    let [event] = <[EventOut; 1]>::try_from(output.events).unwrap();
    assert!(manifest().events.iter().any(|e| e.name == event.name));
    event
}

fn none(output: &Output) {
    assert!(output.accept, "{output:?}");
    assert_eq!(output.events, []);
}

fn rejected(output: &Output, reason: &str) {
    assert!(!output.accept);
    assert_eq!(output.reason, reason);
    assert_eq!(output.events, []);
}

#[test]
fn declares_its_inputs_and_events() {
    let manifest = manifest();
    assert_eq!(manifest.name, "stripe");
    assert!(manifest.icon.starts_with("data:image/svg+xml;base64,"));
    let inputs: Vec<_> = manifest
        .inputs
        .iter()
        .map(|i| (i.name.as_str(), i.secret, i.required))
        .collect();
    assert_eq!(inputs, [("secret", true, true), ("liveOnly", false, false)]);
    let events: Vec<_> = manifest.events.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(
        events,
        [
            "payment.failed",
            "invoice.payment_failed",
            "invoice.payment_action_required",
            "dispute.created",
            "dispute.closed",
            "fraud_warning.created",
            "subscription.created",
            "subscription.updated",
            "subscription.canceled",
            "subscription.trial_ending",
        ]
    );
}

#[test]
fn hook_json_describes_this_hook() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}

#[test]
fn the_readme_names_each_stripe_type() {
    let readme = include_str!("../README.md");
    for (kind, name, _) in EVENTS {
        assert!(
            readme.contains(&format!("| `{kind}` | `{name}` |")),
            "{kind}"
        );
    }
}

#[test]
fn takes_the_vector_of_stripes_own_library() {
    // `stripe.webhooks.generateTestHeaderString({payload, secret, timestamp})`
    // of stripe-node 23.3.0, which its `constructEvent` verifies; `openssl
    // dgst -sha256 -hmac whsec_test_secret` gives the same signature.
    let body = br#"{"id":"evt_test","object":"event","type":"charge.dispute.created"}"#;
    let header = "t=1700000000,v1=66ad2cd57aa4b20099643a3b2adbdb1233e9f523990ae95f092e058c971b0d9c";
    assert_eq!(
        header,
        format!("t={SIGNED},v1={}", signature(SECRET, SIGNED, body))
    );
    let event = one(handle(&delivery(Some(header), body, &json!({}))));
    assert_eq!(event.name, "dispute.created");
    assert_eq!(event.subject, "Stripe dispute opened");
    assert_eq!(event.dedup_key, "evt_test");
    assert_eq!(
        event.payload,
        serde_json::from_slice::<Value>(body).unwrap()
    );
}

#[test]
fn takes_the_docs_header_with_rolled_secrets_and_debug_entries() {
    let body =
        serde_json::to_vec(&stripe_event("charge.dispute.created", fixture("dispute"))).unwrap();
    let good = signature(SECRET, SIGNED, &body);
    let old = signature("whsec_old", SIGNED, &body);
    // The docs' example: two v1 (one per active secret), a sandbox v0 and
    // the unsigned debug entries; any order, unknown entries kept out.
    for header in [
        format!(
            "t={SIGNED},v1={old},v1={good},v0={good},secret=whsec_****PzVt,destination=we_1TN7mG6oEAX7HoXLZoZugElv,payload=a25aefc6"
        ),
        format!("v1={good},v2=new,t={SIGNED},v1={old}"),
        format!("t={SIGNED},v1={good},t=1"),
    ] {
        one(handle(&delivery(Some(&header), &body, &json!({}))));
    }
}

#[test]
fn refuses_what_stripe_did_not_sign() {
    let body =
        serde_json::to_vec(&stripe_event("charge.dispute.created", fixture("dispute"))).unwrap();
    let good = signature(SECRET, SIGNED, &body);
    let no_match = "Stripe-Signature has no v1 signature of its timestamp and the body under the signing secret";
    for (header, reason) in [
        (None, "Stripe-Signature is missing"),
        (
            Some(format!("v1={good}")),
            "Stripe-Signature has no t= timestamp",
        ),
        (
            Some(format!("t=17e8,v1={good}")),
            "the Stripe-Signature timestamp is not a Unix time",
        ),
        (
            Some(format!(" t={SIGNED},v1={good}")),
            "Stripe-Signature has no t= timestamp",
        ),
        // Only v1 counts: the sandbox's v0 is not valid for verification.
        (
            Some(format!("t={SIGNED},v0={good}")),
            "Stripe-Signature has no v1 signature",
        ),
        (
            Some(format!("t={SIGNED}, v1={good}")),
            "Stripe-Signature has no v1 signature",
        ),
        (
            Some(format!("t={SIGNED},v1={}", good.to_uppercase())),
            no_match,
        ),
        (Some(format!("t={},v1={good}", SIGNED + 1)), no_match),
        (
            Some(format!(
                "t={SIGNED},v1={}",
                signature("whsec_other", SIGNED, &body)
            )),
            no_match,
        ),
    ] {
        rejected(
            &handle(&delivery(header.as_deref(), &body, &json!({}))),
            reason,
        );
    }
    let mut changed = body.clone();
    changed.push(b' ');
    rejected(
        &handle(&delivery(
            Some(&format!("t={SIGNED},v1={good}")),
            &changed,
            &json!({}),
        )),
        no_match,
    );
    let mut input = signed(&body, &json!({}));
    input.inputs.insert("secret".into(), json!(""));
    rejected(&handle(&input), "no signing secret is set");
}

#[test]
fn the_timestamp_is_within_five_minutes() {
    let body =
        serde_json::to_vec(&stripe_event("charge.dispute.created", fixture("dispute"))).unwrap();
    let at = |timestamp: i64| {
        let header = format!("t={timestamp},v1={}", signature(SECRET, timestamp, &body));
        handle(&delivery(Some(&header), &body, &json!({})))
    };
    one(at(SIGNED - 300));
    one(at(SIGNED + 300));
    let late = "the Stripe-Signature timestamp is more than 5 minutes from now";
    rejected(&at(SIGNED - 301), late);
    rejected(&at(SIGNED + 301), late);
    let mut input = signed(&body, &json!({}));
    input.now = String::new();
    rejected(
        &handle(&input),
        "the host gave no time to check the Stripe-Signature timestamp",
    );
}

#[test]
fn refuses_a_body_that_is_not_a_snapshot_event() {
    rejected(&handle(&signed(b"{", &json!({}))), "the body is not JSON");
    // A thin event (https://docs.stripe.com/webhooks.md: "Thin" payloads).
    let thin = json!({"id": "evt_1", "object": "v2.core.event", "type": "v1.billing.meter.error_report_triggered"});
    rejected(
        &handled(&thin),
        "not a snapshot event: give the event destination the Snapshot payload, not Thin",
    );
}

#[test]
fn other_types_and_sandbox_events_for_live_only_write_nothing() {
    // The docs' example event: `setup_intent.created`.
    none(&handled(&fixture("event")));
    let sandbox =
        serde_json::to_vec(&stripe_event("charge.dispute.created", fixture("dispute"))).unwrap();
    none(&handle(&signed(&sandbox, &json!({"liveOnly": true}))));
    one(handle(&signed(&sandbox, &json!({"liveOnly": false}))));
    let mut live = stripe_event("charge.dispute.created", fixture("dispute"));
    live["livemode"] = json!(true);
    live["account"] = json!("acct_1032D82eZvKYlo2C");
    let event = one(handle(&signed(
        &serde_json::to_vec(&live).unwrap(),
        &json!({"liveOnly": true}),
    )));
    assert_eq!(event.payload, live);
}

// The payload is the Stripe event exactly as Stripe sent it.
#[test]
fn a_failed_payment() {
    // The docs' PaymentIntent has no error; these fields are the documented
    // `last_payment_error` ones, with an error code and decline code of
    // https://docs.stripe.com/error-codes.md and declines/codes.
    let intent = with(
        fixture("payment_intent"),
        &json!({
            "customer": "cus_NeZwdNtLEOXuvB",
            "last_payment_error": {
                "code": "card_declined",
                "decline_code": "insufficient_funds",
                "message": "Your card has insufficient funds.",
                "type": "card_error"
            }
        }),
    );
    let sent = stripe_event("payment_intent.payment_failed", intent);
    assert_eq!(
        one(handled(&sent)),
        EventOut {
            name: "payment.failed".into(),
            dedup_key: "evt_1NG8Du2eZvKYlo2CUI79vXWy".into(),
            subject: subject("Stripe payment failed: 20.00 USD, Your card has insufficient funds."),
            payload: sent,
            faq: Vec::new(),
        }
    );
}

#[test]
fn an_invoice_that_could_not_be_paid() {
    // The docs' invoice is a draft: these are its fields once finalized and
    // attempted, in their documented shapes.
    let invoice = with(
        fixture("invoice"),
        &json!({
            "number": "1C9B2A3D-0001",
            "amount_due": 1500,
            "attempt_count": 2,
            "next_payment_attempt": 1_682_294_399,
            "hosted_invoice_url": "https://invoice.stripe.com/i/acct_1M2JTkLkdIwHu7ix/test_YWNj",
            "parent": {
                "type": "subscription_details",
                "subscription_details": {"subscription": "sub_1MowQVLkdIwHu7ixeRlqHVzs"}
            }
        }),
    );
    let sent = stripe_event("invoice.payment_failed", invoice);
    assert_eq!(
        one(handled(&sent)),
        EventOut {
            name: "invoice.payment_failed".into(),
            dedup_key: "evt_1NG8Du2eZvKYlo2CUI79vXWy".into(),
            subject: subject("Stripe invoice 1C9B2A3D-0001 payment failed: Jenny Rosen, 15.00 USD"),
            payload: sent,
            faq: Vec::new(),
        }
    );
    // The docs' draft as is: no number, so its id; the customer's email
    // when it has no name.
    let draft = with(fixture("invoice"), &json!({"customer_name": null}));
    let event = one(handled(&stripe_event(
        "invoice.payment_action_required",
        draft,
    )));
    assert_eq!(event.name, "invoice.payment_action_required");
    assert_eq!(
        event.subject,
        subject(
            "Stripe invoice in_1MtHbELkdIwHu7ixl4OzzPMv payment needs the customer to act: jennyrosen@example.com, 0.00 USD"
        )
    );
}

#[test]
fn disputes_opened_and_closed() {
    let sent = stripe_event("charge.dispute.created", fixture("dispute"));
    assert_eq!(
        one(handled(&sent)),
        EventOut {
            name: "dispute.created".into(),
            dedup_key: "evt_1NG8Du2eZvKYlo2CUI79vXWy".into(),
            subject: "Stripe dispute opened: 10.00 USD, general".into(),
            payload: sent,
            faq: Vec::new(),
        }
    );
    let lost = with(fixture("dispute"), &json!({"status": "lost"}));
    let event = one(handled(&stripe_event("charge.dispute.closed", lost)));
    assert_eq!(event.name, "dispute.closed");
    assert_eq!(
        event.subject,
        "Stripe dispute closed (lost): 10.00 USD, general"
    );
}

#[test]
fn an_early_fraud_warning() {
    let sent = stripe_event(
        "radar.early_fraud_warning.created",
        fixture("early_fraud_warning"),
    );
    assert_eq!(
        one(handled(&sent)),
        EventOut {
            name: "fraud_warning.created".into(),
            dedup_key: "evt_1NG8Du2eZvKYlo2CUI79vXWy".into(),
            subject: "Stripe early fraud warning: misc, ch_1234".into(),
            payload: sent,
            faq: Vec::new(),
        }
    );
}

#[test]
fn a_subscription_created_and_ended() {
    let sent = stripe_event("customer.subscription.created", fixture("subscription"));
    assert_eq!(
        one(handled(&sent)),
        EventOut {
            name: "subscription.created".into(),
            dedup_key: "evt_1NG8Du2eZvKYlo2CUI79vXWy".into(),
            subject: "Stripe subscription created (active): sub_1MowQVLkdIwHu7ixeRlqHVzs".into(),
            payload: sent,
            faq: Vec::new(),
        }
    );
    let ended = with(
        fixture("subscription"),
        &json!({
            "status": "canceled",
            "cancellation_details": {"comment": null, "feedback": null, "reason": "payment_failed"}
        }),
    );
    let event = one(handled(&stripe_event(
        "customer.subscription.deleted",
        ended,
    )));
    assert_eq!(event.name, "subscription.canceled");
    assert_eq!(
        event.subject,
        "Stripe subscription ended (canceled): sub_1MowQVLkdIwHu7ixeRlqHVzs"
    );
}

#[test]
fn a_subscription_updated() {
    // `data.previous_attributes`: the updated fields' values before.
    let mut updated = stripe_event(
        "customer.subscription.updated",
        with(fixture("subscription"), &json!({"status": "past_due"})),
    );
    updated["data"]["previous_attributes"] = json!({"status": "active"});
    let event = one(handled(&updated));
    assert_eq!(event.name, "subscription.updated");
    assert_eq!(
        event.subject,
        subject("Stripe subscription now past_due (was active): sub_1MowQVLkdIwHu7ixeRlqHVzs")
    );
    assert_eq!(event.payload, updated);
    let mut updated = event_of_cancel();
    updated["data"]["previous_attributes"] =
        json!({"cancel_at_period_end": false, "cancellation_details": {"reason": null}});
    let event = one(handled(&updated));
    assert_eq!(
        event.subject,
        subject(
            "Stripe subscription updated (cancel_at_period_end, cancellation_details): sub_1MowQVLkdIwHu7ixeRlqHVzs"
        )
    );
    // Nothing said about what changed.
    let mut updated = stripe_event(
        "customer.subscription.updated",
        with(
            fixture("subscription"),
            &json!({"cancel_at": 1_709_164_800}),
        ),
    );
    updated["data"]["previous_attributes"] = Value::Null;
    let event = one(handled(&updated));
    assert_eq!(
        event.subject,
        "Stripe subscription updated: sub_1MowQVLkdIwHu7ixeRlqHVzs"
    );
}

/// A subscription set to cancel at the end of its period, updated.
fn event_of_cancel() -> Value {
    stripe_event(
        "customer.subscription.updated",
        with(
            fixture("subscription"),
            &json!({
                "cancel_at_period_end": true,
                "cancellation_details": {"comment": null, "feedback": null, "reason": "cancellation_requested"}
            }),
        ),
    )
}

#[test]
fn a_trial_ending() {
    let trial = with(
        fixture("subscription"),
        &json!({"status": "trialing", "trial_end": 1_709_164_800}),
    );
    let event = one(handled(&stripe_event(
        "customer.subscription.trial_will_end",
        trial,
    )));
    assert_eq!(event.name, "subscription.trial_ending");
    assert_eq!(
        event.subject,
        subject(
            "Stripe subscription trial ends 2024-02-29 00:00:00 UTC: sub_1MowQVLkdIwHu7ixeRlqHVzs"
        )
    );
    let event = one(handled(&stripe_event(
        "customer.subscription.trial_will_end",
        fixture("subscription"),
    )));
    assert_eq!(
        event.subject,
        "Stripe subscription trial ending: sub_1MowQVLkdIwHu7ixeRlqHVzs"
    );
}

#[test]
fn an_event_without_its_object_or_id_still_says_what_happened() {
    let sent = json!({"object": "event", "type": "payment_intent.payment_failed"});
    assert_eq!(
        one(handled(&sent)),
        EventOut {
            name: "payment.failed".into(),
            dedup_key: String::new(),
            subject: "Stripe payment failed".into(),
            payload: sent,
            faq: Vec::new(),
        }
    );
}

#[test]
fn amounts_are_in_the_currencys_units() {
    let amount = |value: Value| money(&value, "amount");
    assert_eq!(
        amount(json!({"amount": 2000, "currency": "usd"})),
        "20.00 USD"
    );
    assert_eq!(amount(json!({"amount": 5, "currency": "eur"})), "0.05 EUR");
    assert_eq!(
        amount(json!({"amount": -1099, "currency": "gbp"})),
        "-10.99 GBP"
    );
    assert_eq!(amount(json!({"amount": 500, "currency": "jpy"})), "500 JPY");
    assert_eq!(amount(json!({"amount": 500, "currency": "KRW"})), "500 KRW");
    // UGX: a special case written with two decimals.
    assert_eq!(
        amount(json!({"amount": 500, "currency": "ugx"})),
        "5.00 UGX"
    );
    assert_eq!(amount(json!({"amount": 500})), "5.00");
    assert_eq!(
        amount(
            json!({"amount": 500, "currency": "jpy"})
                .get("x")
                .cloned()
                .unwrap_or(json!({}))
        ),
        ""
    );
    assert_eq!(amount(json!({"amount": "500", "currency": "usd"})), "");
    assert_eq!(first(&["", ""]), "");
}
