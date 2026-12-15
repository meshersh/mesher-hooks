// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The FireHydrant hook: for a webhook of FireHydrant's Settings → Webhooks.
//! It takes a request whose `fh-signature` header is the hex HMAC-SHA256 of
//! the body under the webhook's secret, and writes one event for an
//! incident opened, moved to another milestone or resolved, or a Signals
//! alert opened or resolved. The event's payload is the webhook exactly as
//! FireHydrant sent it, for the routes' tools and workflows to read; the
//! hook only names the event and gives it a subject. A registration may
//! watch some incident
//! severities only; anything else (change events, an alert acknowledged or
//! ignored) is accepted and writes nothing.
//!
//! FireHydrant sends an incident's webhook on every change to it (a chat
//! message, a task, a field, a milestone, ...), with the whole incident and
//! no delivery or event id, so the hook writes from its `current_milestone`
//! and keys each event by the incident and the milestone: the host keeps the
//! first and drops the rest. An incident starts at the `started` milestone
//! (opened from an alert) or `acknowledged` (declared by someone), and both
//! write `incident.opened`, once; `resolved` writes `incident.resolved`; any
//! other milestone, custom ones too, `incident.milestone_changed`, once per
//! milestone.
//!
//! Add a webhook (Settings → Webhooks → Add webhook) with the hook's URL, a
//! secret, and the event subscriptions Incidents, Incidents (Private) and
//! Signals as wanted, and paste the same secret into the hook. The signature
//! signs no timestamp, so there is no tolerance to enforce.
//!
//! Everything it reads is in FireHydrant's documentation:
//! - <https://docs.firehydrant.com/docs/webhooks>: setting a webhook up,
//!   `fh-signature`, what fires one, the example payloads, a Signals
//!   alert's `status` and `decision`
//! - <https://docs.firehydrant.com/docs/incident-milestones-lifecycle-phases>:
//!   the milestones an incident starts at

use mesher_hook_sdk::{
    EventOut, HandleInput, Input, InputType, Manifest, Output, svg_icon, valid_hmac_sha256,
};
use serde::Deserialize;
use serde_json::Value;

use payload::{Alert, Incident, Webhook};

mod payload;

/// The milestones an incident is opened at: `started` when it is opened
/// from an alert, `acknowledged` when someone declares it.
const OPENING_MILESTONES: [&str; 2] = ["started", "acknowledged"];

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    Manifest::new("firehydrant", env!("CARGO_PKG_VERSION"))
        .description(
            "Incidents opened, moved to another milestone and resolved, and Signals alerts opened and resolved. Checks fh-signature.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string("secret", "Secret of the FireHydrant webhook")
                .from_provider()
                .required(),
        )
        .input(
            Input::array(
                "severities",
                "Incident severities (empty is every one; Signals alerts carry none and are always written)",
                InputType::String,
            )
            .placeholder("SEV1"),
        )
        .event("incident.opened", "An incident was opened")
        .event(
            "incident.milestone_changed",
            "An incident moved to another milestone (mitigated, a retrospective, closed, ...)",
        )
        .event("incident.resolved", "An incident was resolved")
        .event("alert.opened", "A Signals alert was opened")
        .event("alert.resolved", "A Signals alert was resolved")
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let request = &input.request;
    let secret = input.input_str("secret").unwrap_or_default();
    let signature = request.header("fh-signature").unwrap_or_default();
    if !valid_hmac_sha256(secret.as_bytes(), &request.body, signature) {
        return Output::reject("fh-signature is not the HMAC-SHA256 of the body under the secret");
    }
    let Ok(body) = serde_json::from_slice::<Value>(&request.body) else {
        return Output::reject("the body is not JSON");
    };
    let Ok(webhook) = Webhook::deserialize(&body) else {
        return Output::ignore("the body is not a FireHydrant webhook");
    };
    let picked = match webhook.event.resource_type.as_str() {
        "incident" => incident(&webhook.data.incident, &input.input_strs("severities")),
        "signals_alerts" => alert(&webhook.data.alert),
        // A change event, or anything else.
        _ => None,
    };
    let Some(Picked { name, subject, key }) = picked else {
        return Output::accept(Vec::new());
    };
    Output::accept(vec![
        EventOut::new(name, body).subject(&subject).dedup_key(key),
    ])
}

/// The event a delivery stands for: its name, subject and dedup key.
#[derive(Debug)]
struct Picked {
    name: String,
    subject: String,
    key: String,
}

/// The event of an incident at its current milestone, unless it has none or
/// its severity is not watched.
fn incident(d: &Incident, severities: &[&str]) -> Option<Picked> {
    let milestone = d.current_milestone.as_str();
    if d.id.is_empty() || milestone.is_empty() {
        return None;
    }
    if !severities.is_empty()
        && !severities
            .iter()
            .any(|severity| severity.eq_ignore_ascii_case(&d.severity.slug))
    {
        return None;
    }
    let (name, verb, key) = if OPENING_MILESTONES.contains(&milestone) {
        ("incident.opened", "opened".to_owned(), "opened")
    } else if milestone == "resolved" {
        ("incident.resolved", "resolved".to_owned(), "resolved")
    } else {
        (
            "incident.milestone_changed",
            format!("moved to {milestone}"),
            milestone,
        )
    };
    let which = d
        .number
        .map_or_else(|| d.id.clone(), |number| format!("#{number}"));
    Some(Picked {
        name: name.to_owned(),
        subject: titled(&words(&["FireHydrant", &which, &verb]), &d.name),
        key: format!("incident/{}/{key}", d.id),
    })
}

/// The event of a Signals alert opened or resolved; none for another
/// status.
fn alert(a: &Alert) -> Option<Picked> {
    let verb @ ("opened" | "resolved") = a.status.as_str() else {
        return None;
    };
    if a.id.is_empty() {
        return None;
    }
    Some(Picked {
        name: format!("alert.{verb}"),
        subject: titled(&words(&["FireHydrant alert", verb]), &a.summary),
        key: format!("alert/{}/{verb}", a.id),
    })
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
