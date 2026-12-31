// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Todoist intake: for the webhook of a Todoist app, which posts to one
//! URL what happens in the account of every user who authorized the app. It
//! takes a request whose `X-Todoist-Hmac-SHA256` header is the base64
//! HMAC-SHA256 of the body under the app's client secret, and writes one
//! event for it, named after its `event_name` ([`EVENTS`]). The event's
//! payload is the notification exactly as Todoist sent it. An event name
//! Todoist does not document is accepted and writes nothing.
//!
//! **Every notification arrives more than once.** Todoist takes only an HTTP
//! 200 for an answer, and tries a notification again after 15 minutes, at
//! most three times, on any other. mesher answers every webhook 202, before
//! the intake runs, so to Todoist each delivery failed. The key against
//! duplicates is what keeps the repeats from starting the workflows again:
//! `X-Todoist-Delivery-ID`, which Todoist documents to be the same on each
//! attempt. Without that header the key is the signature, the same for the
//! same body.
//!
//! A webhook sends nothing for a user until that user completed the app's
//! OAuth flow, the one who made the app included. A project shared by two
//! users who both did sends its events for each (`user_id` says for whom),
//! as two notifications with their own ids.
//!
//! Optional inputs narrow the events. `projects` is matched with the
//! project's own id, or the `project_id` of a task or section; an event whose
//! data names no project (a comment on a task, a label, a filter, a reminder)
//! then writes nothing. `labels` is matched with a task's labels, and does
//! not narrow events that are not a task's.
//!
//! The signature covers no time of its own, so there is no tolerance to
//! enforce.
//!
//! Todoist's documentation:
//! - <https://developer.todoist.com/api/v1/#tag/Webhooks>: the activation,
//!   the events, the request with an example (this crate's fixture), its
//!   headers and the attempts.
//! - <https://developer.todoist.com/api/v1/#tag/Authorization/OAuth>: the
//!   flow that activates the webhook.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hmac::{Hmac, KeyInit, Mac};
use mesher_intake_sdk::{EventOut, HandleInput, Input, InputType, Manifest, Output, svg_icon};
use serde_json::Value;
use sha2::Sha256;

/// The header with the body's signature.
pub const SIGNATURE_HEADER: &str = "X-Todoist-Hmac-SHA256";
/// The header with the notification's id, the same on every attempt.
pub const DELIVERY_HEADER: &str = "X-Todoist-Delivery-ID";

/// The most bytes of a key against duplicates.
const MAX_KEY: usize = 255;

/// Every event Todoist documents: its `event_name`, the name of the event
/// the intake writes for it, and what it means.
pub const EVENTS: [(&str, &str, &str); 25] = [
    ("item:added", "task.created", "A task was added"),
    ("item:updated", "task.updated", "A task was updated"),
    ("item:deleted", "task.deleted", "A task was deleted"),
    ("item:completed", "task.completed", "A task was completed"),
    (
        "item:uncompleted",
        "task.reopened",
        "A completed task was uncompleted",
    ),
    ("note:added", "comment.created", "A comment was added"),
    ("note:updated", "comment.updated", "A comment was updated"),
    ("note:deleted", "comment.deleted", "A comment was deleted"),
    ("project:added", "project.created", "A project was added"),
    (
        "project:updated",
        "project.updated",
        "A project was updated",
    ),
    (
        "project:deleted",
        "project.deleted",
        "A project was deleted",
    ),
    (
        "project:archived",
        "project.archived",
        "A project was archived",
    ),
    (
        "project:unarchived",
        "project.restored",
        "A project was unarchived",
    ),
    ("section:added", "section.created", "A section was added"),
    (
        "section:updated",
        "section.updated",
        "A section was updated",
    ),
    (
        "section:deleted",
        "section.deleted",
        "A section was deleted",
    ),
    (
        "section:archived",
        "section.archived",
        "A section was archived",
    ),
    (
        "section:unarchived",
        "section.restored",
        "A section was unarchived",
    ),
    ("label:added", "label.created", "A label was added"),
    ("label:updated", "label.updated", "A label was updated"),
    ("label:deleted", "label.deleted", "A label was deleted"),
    ("filter:added", "filter.created", "A filter was added"),
    ("filter:updated", "filter.updated", "A filter was updated"),
    ("filter:deleted", "filter.deleted", "A filter was deleted"),
    ("reminder:fired", "reminder.fired", "A reminder has fired"),
];

/// What the intake is.
#[must_use]
pub fn manifest() -> Manifest {
    let manifest = Manifest::new("todoist", env!("CARGO_PKG_VERSION"))
        .description(
            "Todoist tasks, comments, projects, sections, labels and filters added, changed or \
             deleted, tasks completed, and reminders. Checks X-Todoist-Hmac-SHA256.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string("clientSecret", "Client secret of the Todoist app")
                .from_provider()
                .required(),
        )
        .input(
            Input::array(
                "projects",
                "Project ids (empty is every project; with any, events that name no project, \
                 such as a comment on a task, write nothing)",
                InputType::String,
            )
            .placeholder("6XR4H993xv8H5qCR"),
        )
        .input(
            Input::array(
                "labels",
                "Labels, one of which a task must have (empty is every task; other events always \
                 pass)",
                InputType::String,
            )
            .placeholder("Food, Shopping"),
        );
    EVENTS
        .into_iter()
        .fold(manifest, |manifest, (_, name, description)| {
            manifest.event(name, description)
        })
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let request = &input.request;
    let secret = input.input_str("clientSecret").unwrap_or_default();
    let signature = request.header(SIGNATURE_HEADER).unwrap_or_default();
    if !signed(secret.as_bytes(), &request.body, signature) {
        return Output::reject(
            "X-Todoist-Hmac-SHA256 is not the signature of the body under the client secret",
        );
    }
    let Ok(body) = serde_json::from_slice::<Value>(&request.body) else {
        return Output::reject("the body is not JSON");
    };
    let Some(sent) = body["event_name"].as_str() else {
        return Output::ignore("the body is not a Todoist event");
    };
    let Some((_, name, _)) = EVENTS.into_iter().find(|(known, ..)| *known == sent) else {
        return Output::accept(Vec::new());
    };
    let data = &body["event_data"];
    if !in_projects(&input.input_strs("projects"), name, data)
        || !labeled(&input.input_strs("labels"), name, data)
    {
        return Output::accept(Vec::new());
    }
    let key = request
        .header(DELIVERY_HEADER)
        .filter(|id| !id.is_empty() && id.len() <= MAX_KEY)
        .unwrap_or(signature)
        .to_owned();
    Output::accept(vec![EventOut::new(name, body).dedup_key(key)])
}

/// Whether `header` is the base64 HMAC-SHA256 of `body` under `secret`,
/// compared in constant time. An empty secret never matches.
fn signed(secret: &[u8], body: &[u8], header: &str) -> bool {
    !secret.is_empty()
        && STANDARD.decode(header).is_ok_and(|signature| {
            Hmac::<Sha256>::new_from_slice(secret)
                .is_ok_and(|mac| mac.chain_update(body).verify_slice(&signature).is_ok())
        })
}

/// Whether the event `name` about `data` is of one of `projects`: a project
/// by its own id, anything else by its `project_id`. No projects take every
/// event.
fn in_projects(projects: &[&str], name: &str, data: &Value) -> bool {
    let id = if name.starts_with("project.") {
        &data["id"]
    } else {
        &data["project_id"]
    };
    projects.is_empty()
        || id
            .as_str()
            .is_some_and(|id| projects.iter().any(|project| project.trim() == id))
}

/// Whether the task `data` has one of `labels`. No labels take every task,
/// and an event that is not a task's always passes.
fn labeled(labels: &[&str], name: &str, data: &Value) -> bool {
    labels.is_empty()
        || !name.starts_with("task.")
        || data["labels"].as_array().is_some_and(|set| {
            set.iter()
                .filter_map(Value::as_str)
                .any(|label| labels.iter().any(|wanted| wanted.trim() == label))
        })
}

#[cfg(test)]
mod tests;
