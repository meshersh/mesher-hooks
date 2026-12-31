// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The `YouTrack` intake: for the Webhook Triggers app of `YouTrack`, which
//! posts to its endpoints, as JSON, what happens to the issues of a project.
//! The app does not sign its requests: it sends each endpoint's token in a
//! header, `X-YouTrack-Token` unless the app's settings name another, and
//! the intake takes a request only when that header holds the registration's
//! token.
//!
//! It writes an event for an issue created, updated or deleted, a comment or
//! a work item added, updated or deleted, and an attachment added or deleted,
//! named after the body's `event` ([`EVENTS`]). An issue's payload is the
//! body exactly as `YouTrack` sent it. The body for comments, work items or
//! attachments carries a list of them: the intake writes one event per item,
//! its payload the whole body with that list cut down to the one item. An
//! `event` the app does not document is accepted and writes nothing.
//!
//! A host takes at most 32 events from one request. Of a request with more
//! items, the first 32 are written and the rest are not; the answer's
//! reason, which mesher shows with the delivery, says how many there were.
//!
//! The app sends no delivery id, and does not send a request again. The key
//! against duplicates is the body's `event`, the issue's id, the `timestamp`
//! and, for an item of a list, its id, else its place in the list (an
//! attachment has no id).
//!
//! Optional inputs narrow the events: `projects` by the project's short name,
//! `fields`, for `issue.updated` only, by the names of the changed fields.
//!
//! `JetBrains`' documentation and source:
//! - <https://www.jetbrains.com/help/youtrack/server/webhook-triggers.html>:
//!   the setup, the header, the token and an example of each body (this
//!   crate's fixtures).
//! - <https://github.com/JetBrains/youtrack-apps/tree/main/packages/webhook-triggers-app>:
//!   the app itself: every `event` it sends, its 5 second timeout, and that
//!   it does not retry.

use mesher_intake_sdk::{
    EventOut, HandleInput, Input, InputType, Manifest, Output, equal, svg_icon,
};
use serde_json::Value;

/// The header that carries the token unless the app's settings name another.
pub const TOKEN_HEADER: &str = "X-YouTrack-Token";

/// The most events one answer may carry.
const MAX_EVENTS: usize = 32;

/// Every event the app sends: its `event`, the name of the event the intake
/// writes for it, what it means, and the body's list of what it is about
/// (empty for an issue's, which has none).
pub const EVENTS: [(&str, &str, &str, &str); 11] = [
    ("issueCreated", "issue.created", "An issue was created", ""),
    (
        "issueUpdated",
        "issue.updated",
        "Fields of an issue changed",
        "",
    ),
    ("issueDeleted", "issue.deleted", "An issue was deleted", ""),
    (
        "commentAdded",
        "comment.created",
        "A comment was added to an issue",
        "comments",
    ),
    (
        "commentUpdated",
        "comment.updated",
        "A comment on an issue was updated",
        "comments",
    ),
    (
        "commentDeleted",
        "comment.deleted",
        "A comment on an issue was deleted",
        "comments",
    ),
    (
        "workItemAdded",
        "work_item.created",
        "A work item (time spent) was added to an issue",
        "workItems",
    ),
    (
        "workItemUpdated",
        "work_item.updated",
        "A work item of an issue was updated",
        "workItems",
    ),
    (
        "workItemDeleted",
        "work_item.deleted",
        "A work item of an issue was deleted",
        "workItems",
    ),
    (
        "issueAttachmentAdded",
        "attachment.created",
        "An attachment was added to an issue",
        "attachments",
    ),
    (
        "issueAttachmentDeleted",
        "attachment.deleted",
        "An attachment was deleted from an issue",
        "attachments",
    ),
];

/// What the intake is.
#[must_use]
pub fn manifest() -> Manifest {
    let manifest = Manifest::new("youtrack", env!("CARGO_PKG_VERSION"))
        .description(
            "YouTrack issues, comments, work items and attachments, from the Webhook Triggers \
             app. Checks its token header, X-YouTrack-Token.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string(
                "token",
                "Token: the webhook token of the endpoint in the Webhook Triggers app (YouTrack \
                 takes no fewer than 32 characters)",
            )
            .secret()
            .required(),
        )
        .input(
            Input::string(
                "tokenHeader",
                "Header name in the app's settings (empty is X-YouTrack-Token)",
            )
            .placeholder(TOKEN_HEADER),
        )
        .input(
            Input::array(
                "projects",
                "Projects, as short names, the PROJECT of PROJECT-123 (empty is every project)",
                InputType::String,
            )
            .placeholder("PROJECT"),
        )
        .input(
            Input::array(
                "fields",
                "Fields, one of which an updated issue must have changed (empty is any; other \
                 events always pass)",
                InputType::String,
            )
            .placeholder("State, Assignee, summary"),
        );
    EVENTS
        .into_iter()
        .fold(manifest, |manifest, (_, name, description, _)| {
            manifest.event(name, description)
        })
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let token = input.input_str("token").unwrap_or_default();
    let header = input
        .input_str("tokenHeader")
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .unwrap_or(TOKEN_HEADER);
    let sent = input.request.header(header).unwrap_or_default();
    if token.is_empty() || !equal(token.as_bytes(), sent.as_bytes()) {
        return Output::reject(
            "the token header (X-YouTrack-Token, or the one the registration names) does not \
             match the token",
        );
    }
    let Ok(body) = serde_json::from_slice::<Value>(&input.request.body) else {
        return Output::reject("the body is not JSON");
    };
    let Some(sent) = body["event"].as_str() else {
        return Output::ignore("the body is not a YouTrack webhook");
    };
    let Some((event, name, _, list)) = EVENTS.into_iter().find(|(known, ..)| *known == sent) else {
        return Output::accept(Vec::new());
    };
    let projects = input.input_strs("projects");
    let fields = input.input_strs("fields");
    if !listed(&projects, &body["project"]["shortName"])
        || (name == "issue.updated" && !changed(&fields, &body["changedFields"]))
    {
        return Output::accept(Vec::new());
    }
    let key = [event, &text(&body["id"]), &text(&body["timestamp"])].join("/");
    write(name, &key, list, body)
}

/// The events `name` of `body`: one per item of its `list`, each with the
/// body cut down to that item, or the body as it is when it has no items.
fn write(name: &str, key: &str, list: &str, mut body: Value) -> Output {
    let items = match body.get_mut(list).map(Value::take) {
        Some(Value::Array(items)) if !items.is_empty() => items,
        Some(other) => {
            body[list] = other;
            Vec::new()
        }
        None => Vec::new(),
    };
    if items.is_empty() {
        return Output::accept(vec![EventOut::new(name, body).dedup_key(key)]);
    }
    let found = items.len();
    let events = items
        .into_iter()
        .take(MAX_EVENTS)
        .enumerate()
        .map(|(place, item)| {
            let id = Some(text(&item["id"]))
                .filter(|id| !id.is_empty())
                .unwrap_or_else(|| place.to_string());
            let mut payload = body.clone();
            payload[list] = Value::Array(vec![item]);
            EventOut::new(name, payload).dedup_key(format!("{key}/{id}"))
        })
        .collect();
    let mut output = Output::accept(events);
    if found > MAX_EVENTS {
        output.reason =
            format!("the request holds {found} {list}: only the first {MAX_EVENTS} are written");
    }
    output
}

/// Whether one of `changes`, an updated issue's `changedFields`, is of one of
/// `fields`; no fields take every update.
fn changed(fields: &[&str], changes: &Value) -> bool {
    fields.is_empty()
        || changes
            .as_array()
            .is_some_and(|all| all.iter().any(|change| listed(fields, &change["name"])))
}

/// Whether `name` is one of `list`, ignoring case; an empty list takes
/// everything.
fn listed(list: &[&str], name: &Value) -> bool {
    let name = text(name).to_lowercase();
    list.is_empty()
        || list
            .iter()
            .any(|wanted| wanted.trim().to_lowercase() == name)
}

/// A string as it is, a number as text; anything else is empty.
fn text(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Number(number) => number.to_string(),
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests;
