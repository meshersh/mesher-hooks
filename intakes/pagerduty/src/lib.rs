// Copyright 2027 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The PagerDuty intake: for a PagerDuty V3 webhook subscription. It takes a
//! request whose `X-PagerDuty-Signature` carries, among its comma-separated
//! `v1=` signatures, the hex HMAC-SHA256 of the body under the
//! subscription's secret, and writes one event for an incident triggered,
//! acknowledged, escalated, reassigned, reopened or resolved, or a note
//! added to one. The event's payload is the webhook exactly as PagerDuty
//! sent it, for the routes' tools and workflows to read; the intake only names
//! the event. The event's `id`, signed with the body,
//! keeps a delivery sent twice from firing twice. A registration may watch
//! some services only; anything else (the test event `pagey.ping`, any
//! other event type) is accepted and writes nothing.
//!
//! Set up a subscription (Configuration → Integrations → Generic Webhooks
//! (v3), or a service's Integrations → Webhooks) with the intake's URL and
//! the event types it writes,
//! and paste the secret PagerDuty shows when it is created. It needs no
//! custom header. The signature signs no timestamp, so there is no
//! tolerance to enforce.
//!
//! Everything it reads is in PagerDuty's documentation:
//! - <https://docs.pagerduty.com/developer/webhooks-overview>: the payload,
//!   the event types and the `data` of each
//! - <https://docs.pagerduty.com/developer/verifying-webhook-signatures>:
//!   `X-PagerDuty-Signature`
//! - <https://docs.pagerduty.com/developer/webhook-behavior>: delivered at
//!   least once, `X-Webhook-Id`
//! - <https://docs.pagerduty.com/integrations/webhooks>: setting a
//!   subscription up, the test event

use mesher_intake_sdk::{
    EventOut, HandleInput, Input, InputType, Manifest, Output, equal, hmac_sha256_hex, svg_icon,
};
use serde_json::Value;

use serde::Deserialize;

use payload::{Event, Webhook};

mod payload;

/// What happens to an incident, as `incident.<verb>` names it, for the
/// events the intake writes.
const INCIDENT_VERBS: [&str; 6] = [
    "triggered",
    "acknowledged",
    "escalated",
    "reassigned",
    "reopened",
    "resolved",
];

/// What the intake is.
#[must_use]
pub fn manifest() -> Manifest {
    Manifest::new("pagerduty", env!("CARGO_PKG_VERSION"))
        .description(
            "Incidents triggered, acknowledged, escalated, reassigned, reopened and resolved, and notes. Checks X-PagerDuty-Signature.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string("secret", "Secret of the PagerDuty webhook subscription")
                .from_provider()
                .required(),
        )
        .input(
            Input::array(
                "services",
                "Service IDs (empty is every service; notes name no service and are skipped when set)",
                InputType::String,
            )
            .placeholder("PF9KMXH"),
        )
        .event("incident.triggered", "An incident was triggered")
        .event("incident.acknowledged", "An incident was acknowledged")
        .event(
            "incident.escalated",
            "An incident was escalated to another user",
        )
        .event(
            "incident.reassigned",
            "An incident was reassigned to another user",
        )
        .event("incident.reopened", "A resolved incident was reopened")
        .event("incident.resolved", "An incident was resolved")
        .event("incident.annotated", "A note was added to an incident")
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let request = &input.request;
    let secret = input.input_str("secret").unwrap_or_default();
    let signatures = request.header("x-pagerduty-signature").unwrap_or_default();
    if !signed(secret.as_bytes(), &request.body, signatures) {
        return Output::reject(
            "X-PagerDuty-Signature has no v1 signature of the body under the secret",
        );
    }
    let Ok(body) = serde_json::from_slice::<Value>(&request.body) else {
        return Output::reject("the body is not JSON");
    };
    let Ok(webhook) = Webhook::deserialize(&body) else {
        return Output::ignore("the body is not a PagerDuty V3 webhook event");
    };
    let event = &webhook.event;
    let services = input.input_strs("services");
    let picked = match event.kind.strip_prefix("incident.") {
        Some("annotated") => note(&services),
        Some(verb) if INCIDENT_VERBS.contains(&verb) => incident(verb, event, &services),
        // The test event, another event type, or a service not watched.
        _ => None,
    };
    let Some(name) = picked else {
        return Output::accept(Vec::new());
    };
    // The event's id is signed with the body; the delivery's id, which
    // PagerDuty documents for de-duplication, is not.
    let key = if event.id.is_empty() {
        request.header("x-webhook-id").unwrap_or_default()
    } else {
        &event.id
    };
    Output::accept(vec![EventOut::new(name, body).dedup_key(key)])
}

/// Whether one of the `v1` signatures in `header`, comma-separated as
/// `v1=<hex>`, is the HMAC-SHA256 of `body` under `secret`, in any case.
/// Each is compared in constant time; an empty secret never matches.
fn signed(secret: &[u8], body: &[u8], header: &str) -> bool {
    if secret.is_empty() {
        return false;
    }
    let expected = hmac_sha256_hex(secret, body);
    header
        .split(',')
        .filter_map(|signature| signature.trim().strip_prefix("v1="))
        .any(|signature| {
            equal(
                expected.as_bytes(),
                signature.to_ascii_lowercase().as_bytes(),
            )
        })
}

/// The name of an incident's `incident.<verb>`, unless its service is not
/// watched.
fn incident(verb: &str, event: &Event, services: &[&str]) -> Option<String> {
    let service = &event.data.service.id;
    if !services.is_empty() && !services.contains(&service.as_str()) {
        return None;
    }
    Some(format!("incident.{verb}"))
}

/// The name of a note added to an incident. A note's data names its
/// incident but not the incident's service, so a registration that watches
/// some services only takes no note.
fn note(services: &[&str]) -> Option<String> {
    if !services.is_empty() {
        return None;
    }
    Some("incident.annotated".to_owned())
}

#[cfg(test)]
mod tests;
