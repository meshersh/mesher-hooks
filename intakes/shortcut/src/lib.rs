// Copyright 2027 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Shortcut intake: for an Outgoing Webhook of a Shortcut workspace. It
//! takes a request whose `Payload-Signature` is the hex HMAC-SHA256 of the
//! body under the secret given when the webhook was made. (Shortcut signs
//! nothing for a webhook made without a secret: the intake refuses those.)
//!
//! It writes an event for a story created, updated or deleted and for an epic
//! created, updated or deleted; a story updated also writes
//! `story.state_changed`, `story.completed` and `story.assigned` when that is
//! what changed. Each event's payload is the body exactly as Shortcut sent
//! it; the intake only names the event.
//!
//! One body is one change by one member. Its `actions` list what that did to
//! the entity it was made on, `primary_id`, and to others it affected. The
//! intake reads only the primary entity's action, so that one change is not
//! reported again for everything it touched. Shortcut leaves `primary_id` out
//! when no single entity is responsible: the intake then reads every action and
//! writes each event once, however many stories or epics it is about.
//!
//! Shortcut also sends changes of comments and tasks, but does not document
//! the `entity_type` of either: they are accepted and write nothing.
//!
//! The dedup key is the body's `id`, "unique identifier for the webhook
//! event", and the event's name, as one body can become several events.
//!
//! The webhooks of Shortcut Open Agents are another product, signed with
//! `Shortcut-Signature` and with another body: this intake does not take them.
//!
//! Shortcut's documentation:
//! - <https://developer.shortcut.com/api/webhook/v1>: what is sent, the body
//!   with an example (this crate's fixture) and the signature.
//! - <https://www.shortcut.com/help/admin/webhooks>: making a webhook, in the
//!   settings or with the API.
//! - <https://developer.shortcut.com/api/rest/v3>: the actions `create`,
//!   `update` and `delete` and the `changes` of a story, in its history.

use mesher_intake_sdk::{
    EventOut, HandleInput, Input, Manifest, Output, svg_icon, valid_hmac_sha256,
};
use serde::Deserialize;
use serde_json::Value;

use payload::{Action, Webhook};

mod payload;

/// The header with the body's signature.
pub const SIGNATURE_HEADER: &str = "Payload-Signature";

/// A story was created.
pub const STORY_CREATED: &str = "story.created";
/// Anything about a story changed.
pub const STORY_UPDATED: &str = "story.updated";
/// A story moved to another workflow state.
pub const STORY_STATE_CHANGED: &str = "story.state_changed";
/// A story was completed.
pub const STORY_COMPLETED: &str = "story.completed";
/// An owner was added to a story.
pub const STORY_ASSIGNED: &str = "story.assigned";
/// A story was deleted.
pub const STORY_DELETED: &str = "story.deleted";
/// An epic was created.
pub const EPIC_CREATED: &str = "epic.created";
/// Anything about an epic changed.
pub const EPIC_UPDATED: &str = "epic.updated";
/// An epic was deleted.
pub const EPIC_DELETED: &str = "epic.deleted";

/// The events the intake writes, in this order, each with what it means.
const EVENTS: [(&str, &str); 9] = [
    (STORY_CREATED, "A story was created"),
    (
        STORY_UPDATED,
        "Anything about a story changed; it also comes with the three events below",
    ),
    (
        STORY_STATE_CHANGED,
        "A story moved to another workflow state, such as Ready for Deploy",
    ),
    (STORY_COMPLETED, "A story was completed"),
    (STORY_ASSIGNED, "An owner was added to a story"),
    (STORY_DELETED, "A story was deleted"),
    (EPIC_CREATED, "An epic was created"),
    (EPIC_UPDATED, "Anything about an epic changed"),
    (EPIC_DELETED, "An epic was deleted"),
];

/// What the intake is.
#[must_use]
pub fn manifest() -> Manifest {
    let manifest = Manifest::new("shortcut", env!("CARGO_PKG_VERSION"))
        .description(
            "Shortcut stories created, updated, moved to another state, completed, assigned and \
             deleted, and epics created, updated and deleted. Checks Payload-Signature.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string(
                "secret",
                "Secret given to the Shortcut webhook when it was made (at most 128 characters)",
            )
            .secret()
            .required(),
        );
    EVENTS
        .into_iter()
        .fold(manifest, |manifest, (name, description)| {
            manifest.event(name, description)
        })
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let request = &input.request;
    let secret = input.input_str("secret").unwrap_or_default();
    if secret.is_empty() {
        return Output::reject("no secret is set");
    }
    let Some(signature) = request.header(SIGNATURE_HEADER) else {
        return Output::reject("Payload-Signature is missing: give the webhook a secret");
    };
    if !valid_hmac_sha256(secret.as_bytes(), &request.body, signature.trim()) {
        return Output::reject(
            "Payload-Signature is not the HMAC-SHA256 of the body under the secret",
        );
    }
    let Ok(body) = serde_json::from_slice::<Value>(&request.body) else {
        return Output::reject("the body is not JSON");
    };
    let Ok(webhook) = Webhook::deserialize(&body) else {
        return Output::ignore("the body is not a Shortcut webhook event");
    };
    let events = event_names(&webhook)
        .into_iter()
        .map(|name| {
            let event = EventOut::new(name, body.clone());
            if webhook.id.is_empty() {
                event
            } else {
                event.dedup_key(format!("{}/{name}", webhook.id))
            }
        })
        .collect();
    Output::accept(events)
}

/// The events of one body, each once: of the primary entity's action, or of
/// every action when no action is the primary entity's.
fn event_names(webhook: &Webhook) -> Vec<&'static str> {
    let primary = webhook
        .actions
        .iter()
        .find(|action| !webhook.primary_id.is_empty() && action.id == webhook.primary_id);
    let actions = primary.map_or(webhook.actions.as_slice(), std::slice::from_ref);
    let found: Vec<&str> = actions.iter().flat_map(action_events).collect();
    EVENTS
        .into_iter()
        .map(|(name, _)| name)
        .filter(|name| found.contains(name))
        .collect()
}

/// The events of one action.
fn action_events(action: &Action) -> Vec<&'static str> {
    match (action.entity_type.as_str(), action.verb.as_str()) {
        ("story", "create") => vec![STORY_CREATED],
        ("story", "update") => {
            let mut names = vec![STORY_UPDATED];
            if action.changes.contains_key("workflow_state_id") {
                names.push(STORY_STATE_CHANGED);
            }
            if action.completes() {
                names.push(STORY_COMPLETED);
            }
            if action.assigns() {
                names.push(STORY_ASSIGNED);
            }
            names
        }
        ("story", "delete") => vec![STORY_DELETED],
        ("epic", "create") => vec![EPIC_CREATED],
        ("epic", "update") => vec![EPIC_UPDATED],
        ("epic", "delete") => vec![EPIC_DELETED],
        // A comment, a task, a branch, a label, ...
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests;
