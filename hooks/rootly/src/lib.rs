// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Rootly hook: for a Rootly outgoing webhook endpoint. It takes a
//! request whose `X-Rootly-Signature` (`t=<timestamp>,v1=<signature>`)
//! carries the hex HMAC-SHA256 of the timestamp followed by the body under
//! the endpoint's signing secret, signed within five minutes of now, and
//! writes one event for an incident created, updated, mitigated, resolved
//! or cancelled, or an alert created. The event's payload is the delivery
//! exactly as Rootly sent it, for the routes' tools and workflows to read;
//! the hook only names the event and gives it a subject. The event's `id`,
//! signed with the body and the same on every retry, keeps a delivery sent
//! twice from firing twice. A registration may take alerts of some urgencies only;
//! anything else (retrospectives, pulses, workflow runs, any other event
//! type) is accepted and writes nothing.
//!
//! Set up an endpoint (Settings → Webhooks → New Webhook) with the hook's
//! URL and the event types it writes (an empty list sends every event), and
//! paste the signing secret Rootly shows once when it is saved.
//!
//! Everything it reads is in Rootly's documentation:
//! - <https://docs.rootly.com/configuration/webhooks.md>: setting an
//!   endpoint up, the event types, retries with the same event id,
//!   `X-Rootly-Signature`
//! - <https://docs.rootly.com/configuration/event-payloads.md>: the
//!   payloads of `incident.*` and `alert.*`

use mesher_hook_sdk::{EventOut, HandleInput, Input, InputType, Manifest, Output, svg_icon};
use serde_json::Value;

use serde::Deserialize;

use payload::{Data, Webhook};

mod auth;
mod payload;

/// What happens to an incident, as `incident.<verb>` names it, for the
/// events the hook writes.
const INCIDENT_VERBS: [&str; 5] = ["created", "updated", "mitigated", "resolved", "cancelled"];

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    Manifest::new("rootly", env!("CARGO_PKG_VERSION"))
        .description(
            "Incidents created, updated, mitigated, resolved and cancelled, and alerts created. Checks X-Rootly-Signature.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string("secret", "Signing secret of the Rootly webhook endpoint")
                .from_provider()
                .required(),
        )
        .input(
            Input::array(
                "urgencies",
                "Alert urgencies (empty is every alert; incidents are not narrowed)",
                InputType::String,
            )
            .placeholder("high"),
        )
        .event("incident.created", "An incident was opened")
        .event("incident.updated", "A field of an incident changed")
        .event("incident.mitigated", "An incident was marked as mitigated")
        .event("incident.resolved", "An incident was resolved")
        .event("incident.cancelled", "An incident was cancelled")
        .event("alert.created", "An alert was created")
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let request = &input.request;
    let secret = input.input_str("secret").unwrap_or_default();
    if let Err(reason) = auth::check(secret, request, &input.now) {
        return Output::reject(reason);
    }
    let Ok(body) = serde_json::from_slice::<Value>(&request.body) else {
        return Output::reject("the body is not JSON");
    };
    let Ok(webhook) = Webhook::deserialize(&body) else {
        return Output::ignore("the body is not a Rootly webhook event");
    };
    let kind = webhook.event.kind.as_str();
    let picked = match kind.strip_prefix("incident.") {
        Some(verb) if INCIDENT_VERBS.contains(&verb) => Some(incident(verb, &webhook.data)),
        _ if kind == "alert.created" => alert(&webhook.data, &input.input_strs("urgencies")),
        // Another event type, or an alert of an urgency not watched.
        _ => None,
    };
    let Some((name, subject)) = picked else {
        return Output::accept(Vec::new());
    };
    Output::accept(vec![
        EventOut::new(name, body)
            .subject(&subject)
            .dedup_key(webhook.event.id),
    ])
}

/// The name and subject of an incident's `incident.<verb>`.
fn incident(verb: &str, d: &Data) -> (String, String) {
    let name = d
        .sequential_id
        .map_or_else(|| d.id.clone(), |number| format!("#{number}"));
    (
        format!("incident.{verb}"),
        titled(&words(&["Rootly", &name, verb]), &d.title),
    )
}

/// The name and subject of an alert created, unless its urgency is not
/// watched.
fn alert(d: &Data, urgencies: &[&str]) -> Option<(String, String)> {
    let urgency = &d.alert_urgency.urgency;
    if !urgencies.is_empty()
        && !urgencies
            .iter()
            .any(|watched| watched.eq_ignore_ascii_case(urgency))
    {
        return None;
    }
    Some((
        "alert.created".to_owned(),
        titled("Rootly alert", &d.summary),
    ))
}

/// The words that are not empty, separated by spaces.
fn words(words: &[&str]) -> String {
    words
        .iter()
        .filter(|word| !word.is_empty())
        .copied()
        .collect::<Vec<_>>()
        .join(" ")
}

/// `head`, then `: ` and `title` when there is one.
fn titled(head: &str, title: &str) -> String {
    if title.is_empty() {
        head.to_owned()
    } else {
        format!("{head}: {title}")
    }
}

#[cfg(test)]
mod tests;
