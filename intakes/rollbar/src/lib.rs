// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Rollbar intake: for a project's Webhook notifications (Settings →
//! Notifications → Webhook), with the intake's token in the URL as the `auth`
//! query parameter. It writes an event when an item (an error or message)
//! is new, reactivated, reopened, resolved, at a high occurrence rate or at
//! its 10th, 100th, 1,000th, … occurrence, or when a deploy was reported.
//! The event's payload is the notification exactly as Rollbar sent it, for
//! the routes' tools and workflows to read; the intake only names the event
//! and gives it a dedup key. A registration may watch some environments only;
//! anything else (an "Every occurrence" rule, say) is accepted and writes
//! nothing.
//!
//! Rollbar signs nothing: its docs recommend a token of your own "into your
//! URI like `https://hook.yoursite.com/poke?auth=abc123seekrettttt`" that the
//! server checks each time. So the intake's URL ends with `&auth=<token>`, and
//! a request whose `auth` is not the registration's token is refused.
//!
//! Everything it reads is in Rollbar's documentation:
//!
//! - <https://docs.rollbar.com/docs/webhooks>: the triggers and their
//!   `event_name` (`new_item`, `reactivated_item`, `reopened_item`,
//!   `resolved_item`, `item_velocity`, `exp_repeat_item`, `deploy`;
//!   `occurrence` is not written), the body `{event_name, data}` with
//!   `data.item` or `data.deploy` ("the same data returned by our Read
//!   API"), `data.url`, `data.occurrences` and `data.trigger`
//!   (`window_size_description`, `threshold`), the JSON examples (the
//!   fixtures), JSON as the default format (XML is chosen per rule), and
//!   "Security": the token in the URI.
//! - <https://docs.rollbar.com/reference/get-an-item-by-id>: the item's
//!   `id`, `counter`, `project_id`, `environment`, `title`, `level`,
//!   `total_occurrences`, `last_activated_timestamp`,
//!   `last_resolved_timestamp`, `last_muted_timestamp`,
//!   `activating_occurrence_id` and `last_occurrence_id`.
//! - <https://docs.rollbar.com/docs/notifications>: what each trigger means
//!   ("Item Reopened": "An error/message is marked Active by a user", "Item
//!   Reactivated": "occurs again after being marked Resolved").
//!
//! An item reactivated is also unresolved, as with the Sentry intake: it
//! writes `issue.unresolved` and `issue.regressed`, each with the whole
//! notification, so a route on `issue.unresolved` hears of every item active
//! again.
//!
//! Rollbar's docs name no delivery or event id: each dedup key is made of
//! the event and the item's or deploy's fields that change when the same
//! thing happens again.

use mesher_intake_sdk::{
    EventOut, HandleInput, Input, InputType, Manifest, Output, equal, svg_icon,
};
use serde_json::Value;

/// Why a request is refused when its URL does not carry the token.
const NO_TOKEN: &str = "the intake URL's auth parameter is not the intake's token";
/// Why a request is refused when its body is not JSON.
const NOT_JSON: &str = "the body is not JSON: set the webhook rule's format to JSON";

/// The events: Rollbar's `event_name`, the event it becomes and what that
/// means. `reactivated_item` also writes `issue.unresolved` first.
const EVENTS: [(&str, &str, &str); 7] = [
    (
        "new_item",
        "issue.created",
        "A new item: an error or message seen for the first time",
    ),
    (
        "reopened_item",
        "issue.unresolved",
        "An item is active again: marked active by a user, or reactivated (with issue.regressed)",
    ),
    (
        "reactivated_item",
        "issue.regressed",
        "An item occurred again after it was resolved",
    ),
    ("resolved_item", "issue.resolved", "An item was resolved"),
    (
        "item_velocity",
        "issue.spiking",
        "An item reached a high occurrence rate",
    ),
    (
        "exp_repeat_item",
        "issue.milestone",
        "An item reached its 10th, 100th, 1,000th, … occurrence",
    ),
    ("deploy", "deploy.reported", "A deploy was reported"),
];

/// What the intake is.
#[must_use]
pub fn manifest() -> Manifest {
    let mut manifest = Manifest::new("rollbar", env!("CARGO_PKG_VERSION"))
        .description(
            "Items new, reactivated, reopened, resolved or at a high rate, and deploys. Checks the auth token in the URL.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string(
                "token",
                "Token (letters and digits only): the webhook URL in Rollbar is the intake URL ending with &auth=<token>",
            )
            .secret()
            .required(),
        )
        .input(
            Input::array(
                "environments",
                "Environments (empty is every environment)",
                InputType::String,
            )
            .placeholder("production"),
        );
    for (_, name, description) in EVENTS {
        manifest = manifest.event(name, description);
    }
    manifest
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let token = input.input_str("token").unwrap_or_default();
    let sent = input.request.query("auth").unwrap_or_default();
    // An empty token never matches.
    if token.is_empty() || !equal(token.as_bytes(), sent.as_bytes()) {
        return Output::reject(NO_TOKEN);
    }
    let Ok(body) = serde_json::from_slice::<Value>(&input.request.body) else {
        return Output::reject(NOT_JSON);
    };
    let rollbar_event = text(&body, "/event_name");
    let Some(&(_, name, _)) = EVENTS.iter().find(|(e, _, _)| *e == rollbar_event) else {
        // Every occurrence, or a trigger this intake does not write.
        return Output::accept(Vec::new());
    };
    let data = body.get("data").unwrap_or(&Value::Null);
    let deploy = rollbar_event == "deploy";
    // The deploy or item the event is about, if its environment is watched.
    let about = data
        .get(if deploy { "deploy" } else { "item" })
        .filter(|about| about.is_object() && watched(input, text(about, "/environment")));
    // Nothing for an environment not watched, or a body without its item
    // or deploy.
    let Some(about) = about else {
        return Output::accept(Vec::new());
    };
    let key = if deploy {
        format!("deploy/{}", scalar(about, "/id"))
    } else {
        item_key(rollbar_event, data, about)
    };
    let event = |name: &str, payload: Value| {
        let key = if deploy {
            key.clone()
        } else {
            // One delivery, two events (reactivated): a key each.
            format!("{key}/{name}")
        };
        EventOut::new(name, payload).dedup_key(key)
    };
    // Each event carries the whole notification.
    let mut events = Vec::new();
    if rollbar_event == "reactivated_item" {
        events.push(event("issue.unresolved", body.clone()));
    }
    events.push(event(name, body));
    Output::accept(events)
}

/// Whether the registration watches `environment`.
fn watched(input: &HandleInput, environment: &str) -> bool {
    let environments = input.input_strs("environments");
    environments.is_empty() || environments.contains(&environment)
}

/// The dedup key of an item's notification, from the fields that change
/// when the same thing happens again.
fn item_key(rollbar_event: &str, data: &Value, item: &Value) -> String {
    let id = scalar(item, "/id");
    match rollbar_event {
        "new_item" => format!("{rollbar_event}/{id}"),
        "exp_repeat_item" => format!("{rollbar_event}/{id}/{}", scalar(data, "/occurrences")),
        // Each High occurrence rate rule the occurrence passed.
        "item_velocity" => format!(
            "{rollbar_event}/{id}/{}/{}/{}",
            scalar(item, "/last_occurrence_id"),
            scalar(data, "/trigger/threshold"),
            scalar(data, "/trigger/window_size"),
        ),
        // Resolved, reopened, reactivated: each time anew.
        _ => format!(
            "{rollbar_event}/{id}/{}/{}/{}/{}",
            scalar(item, "/last_activated_timestamp"),
            scalar(item, "/last_resolved_timestamp"),
            scalar(item, "/last_muted_timestamp"),
            scalar(item, "/activating_occurrence_id"),
        ),
    }
}

/// The string at `pointer` in `value`; empty when it is missing or not a
/// string.
fn text<'a>(value: &'a Value, pointer: &str) -> &'a str {
    value
        .pointer(pointer)
        .and_then(Value::as_str)
        .unwrap_or_default()
}

/// The string or number at `pointer` in `value`, as text; empty when it is
/// missing or something else (`null`).
fn scalar(value: &Value, pointer: &str) -> String {
    match value.pointer(pointer) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests;
