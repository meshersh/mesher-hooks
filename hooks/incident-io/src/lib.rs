// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The incident.io hook: for an endpoint in incident.io's Settings →
//! Webhooks. It takes a request signed the way Svix, which delivers
//! incident.io's webhooks, signs (`webhook-id`, `webhook-timestamp`,
//! `webhook-signature`; see [`auth`]) and writes one event for an incident
//! created, its status changed, or resolved (moved into a post-incident or
//! closed status), or a follow-up created. The event's payload is the
//! webhook exactly as incident.io sent it, for the routes' tools and
//! workflows to read; the hook only names the event and gives it a subject.
//! `webhook-id`, the same when Svix sends a message again and signed with
//! the body, keeps it from firing twice. A registration may watch some
//! severities or incident types only; anything else is accepted and writes
//! nothing.
//!
//! Private incidents and their follow-ups come with their id only, so a
//! registration that watches some severities or types skips them, as it
//! does follow-ups, whose payload names neither.
//!
//! Set up an endpoint with the hook's URL, subscribe it to the event types
//! below, and paste its **Signing secret** (`whsec_…`). It needs no custom
//! header.
//!
//! - `public_incident.incident_created_v2`,
//!   `private_incident.incident_created_v2` → `incident.created`
//! - `public_incident.incident_status_updated_v2` →
//!   `incident.status_changed`, or `incident.resolved`
//! - `public_incident.follow_up_created_v2`,
//!   `private_incident.follow_up_created_v2` → `follow_up.created`
//!
//! Everything it reads is in incident.io's documentation:
//! - <https://docs.incident.io/api-reference/webhooks>: Svix, the signature
//!   headers, private resources carrying their id only
//! - <https://docs.incident.io/openapi/webhooks.json>: every event type, its
//!   schema and example (one page each under
//!   <https://docs.incident.io/api-reference/incident-v2/created-public> and
//!   its neighbours)
//! - <https://docs.incident.io/incidents/lifecycle>: triage, active and
//!   post-incident statuses
//! - <https://docs.svix.com/receiving/verifying-payloads/how-manual>: what
//!   is signed, the `whsec_` secret, `webhook-id` the same on a resend

use mesher_hook_sdk::{EventOut, HandleInput, Input, InputType, Manifest, Output, svg_icon};
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

use payload::{FollowUp, Incident, StatusChange};

mod auth;
mod payload;

/// The status categories of an incident whose impact is over: post-incident
/// (`learning`) and `closed`.
const RESOLVED: [&str; 2] = ["learning", "closed"];

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    Manifest::new("incident-io", env!("CARGO_PKG_VERSION"))
        .description(
            "Incidents created, changing status and resolved, and follow-ups created. Checks webhook-signature (Svix).",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string("signingSecret", "Signing secret of the incident.io webhook endpoint")
                .from_provider()
                .required()
                .placeholder("whsec_…"),
        )
        .input(
            Input::array(
                "severities",
                "Severity names (empty is every severity; private incidents and follow-ups are skipped when set)",
                InputType::String,
            )
            .placeholder("Critical, Major"),
        )
        .input(
            Input::array(
                "incidentTypes",
                "Incident type names (empty is every type; private incidents and follow-ups are skipped when set)",
                InputType::String,
            )
            .placeholder("Production Outage"),
        )
        .event("incident.created", "An incident was created")
        .event("incident.status_changed", "An incident moved to another status")
        .event(
            "incident.resolved",
            "An incident moved into a post-incident or closed status",
        )
        .event("follow_up.created", "A follow-up was created on an incident")
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let request = &input.request;
    let secret = input.input_str("signingSecret").unwrap_or_default();
    if let Err(reason) = auth::check(secret, request, &input.now) {
        return Output::reject(reason);
    }
    let Ok(body) = serde_json::from_slice::<Value>(&request.body) else {
        return Output::reject("the body is not JSON");
    };
    let Value::Object(body) = body else {
        return Output::ignore("the body is not an incident.io webhook");
    };
    let kind = match body.get("event_type") {
        Some(Value::String(kind)) => kind.clone(),
        _ => return Output::ignore("the body has no event_type"),
    };
    let filter = Filter {
        severities: input.input_strs("severities"),
        types: input.input_strs("incidentTypes"),
    };
    let picked = match kind.as_str() {
        "public_incident.incident_created_v2" => data(&body, &kind)
            .map(|incident: Incident| filter.watches(&incident).then(|| created(&incident))),
        "public_incident.incident_status_updated_v2" => {
            data(&body, &kind).map(|change: StatusChange| {
                filter
                    .watches(&change.incident)
                    .then(|| status_changed(&change))
            })
        }
        "public_incident.follow_up_created_v2" => data(&body, &kind)
            .map(|follow_up: FollowUp| filter.is_empty().then(|| follow_up_created(&follow_up))),
        // A private incident or follow-up: its id only.
        "private_incident.incident_created_v2" => private(&body, &kind).then(|| {
            filter.is_empty().then(|| {
                (
                    "incident.created",
                    "incident.io private incident created".to_owned(),
                )
            })
        }),
        "private_incident.follow_up_created_v2" => private(&body, &kind).then(|| {
            filter.is_empty().then(|| {
                (
                    "follow_up.created",
                    "incident.io follow-up on a private incident".to_owned(),
                )
            })
        }),
        // The other event types.
        _ => Some(None),
    };
    match picked {
        None => Output::ignore(format!("the body is not an incident.io {kind} webhook")),
        Some(None) => Output::accept(Vec::new()),
        Some(Some((name, subject))) => {
            let key = request.header("webhook-id").unwrap_or_default();
            Output::accept(vec![
                EventOut::new(name, Value::Object(body))
                    .subject(&subject)
                    .dedup_key(key),
            ])
        }
    }
}

/// The data of an event of type `kind`, which sits under the key `kind`;
/// `None` when it is missing or not of that shape.
fn data<T: DeserializeOwned>(body: &Map<String, Value>, kind: &str) -> Option<T> {
    T::deserialize(body.get(kind)?).ok()
}

/// Whether the data of a private resource's event of type `kind`, which
/// sits under the key `kind`, is there and an object.
fn private(body: &Map<String, Value>, kind: &str) -> bool {
    body.get(kind).is_some_and(Value::is_object)
}

/// The severities and incident types a registration watches, by name; an
/// empty list watches every one.
#[derive(Debug)]
struct Filter<'a> {
    severities: Vec<&'a str>,
    types: Vec<&'a str>,
}

impl Filter<'_> {
    /// Whether it watches everything, so also what names neither.
    fn is_empty(&self) -> bool {
        self.severities.is_empty() && self.types.is_empty()
    }

    /// Whether it watches `incident`.
    fn watches(&self, incident: &Incident) -> bool {
        let one_of = |list: &[&str], name: &str| list.is_empty() || list.contains(&name);
        one_of(&self.severities, &incident.severity.name)
            && one_of(&self.types, &incident.kind.name)
    }
}

/// The name and subject of an incident created.
fn created(incident: &Incident) -> (&'static str, String) {
    ("incident.created", subject(incident, "created"))
}

/// The name and subject of an incident's status changed:
/// `incident.resolved` when it moved into a post-incident or closed status
/// from any other, else `incident.status_changed`.
fn status_changed(change: &StatusChange) -> (&'static str, String) {
    let (from, to) = (&change.previous_status, &change.new_status);
    let resolved =
        RESOLVED.contains(&to.category.as_str()) && !RESOLVED.contains(&from.category.as_str());
    let (name, verb) = if resolved {
        ("incident.resolved", "resolved")
    } else {
        ("incident.status_changed", "status changed")
    };
    (name, subject(&change.incident, verb))
}

/// The name and subject of a follow-up created.
fn follow_up_created(follow_up: &FollowUp) -> (&'static str, String) {
    (
        "follow_up.created",
        titled("incident.io follow-up", &follow_up.title),
    )
}

/// An incident's subject.
fn subject(incident: &Incident, verb: &str) -> String {
    titled(
        &words(&["incident.io", reference(incident), verb]),
        &incident.name,
    )
}

/// What an incident is called across incident.io (`INC-123`), else its id.
fn reference(incident: &Incident) -> &str {
    if incident.reference.is_empty() {
        &incident.id
    } else {
        &incident.reference
    }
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
