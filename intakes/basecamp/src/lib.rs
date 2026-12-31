// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Basecamp intake: for a webhook of a Basecamp project, which posts JSON
//! to its payload URL whenever something in the project changes.
//!
//! Basecamp documents no signature and no custom headers for these requests:
//! a webhook is a payload URL and the types it is about. So the payload URL
//! carries the registration's token in the query parameter [`TOKEN_PARAM`],
//! and the intake takes a request only when that parameter holds the token.
//! The token is only as private as that URL. Everyone in the project who can
//! use webhooks can list them, payload URLs included.
//!
//! The body's `kind` says what happened, as `<type>_<action>`, and the intake
//! writes one event for each. Basecamp has 18 types and a dozen actions for
//! all of them, more events than an intake may declare (64). So the types
//! people work with ([`TYPES`]) have their own events for being created,
//! edited, archived and trashed, such as `message.updated`, and for what
//! only they do (`todo.completed`, `card.assigned`, `question.paused`).
//! Everything else is `recording.<action>`, by Basecamp's word for any
//! content: the other types' events, and what is rarer for every type
//! (restored, deleted, copied, ...). The payload's `kind` tells the type.
//!
//! The event's payload is the body exactly as Basecamp sent it; the intake
//! only names the event. A registration may take only some projects. A kind
//! with another action is accepted and writes nothing.
//!
//! The dedup key is the body's `id`, the id of the event in Basecamp, which
//! every attempt to deliver it repeats.
//!
//! Basecamp's documentation:
//! - <https://github.com/basecamp/bc3-api/blob/master/sections/webhooks.md>:
//!   the webhook's types, an example body, the kinds, `details` of an
//!   assignment, the attempts and the API that makes a webhook.
//! - <https://5.basecamp-help.com/article/1151-building-on-basecamp>: the
//!   project's menu that sets webhooks up.
//! - <https://github.com/basecamp/basecamp-sdk/blob/main/typescript/src/webhooks/events.ts>:
//!   how the kinds of types of two words are spelled
//!   (`question_answer_created`, `schedule_entry_created`), and the edits it
//!   calls `_changed`, which the documentation calls `_title_updated` and
//!   `_content_updated`: the intake takes both.

use mesher_intake_sdk::{
    EventOut, HandleInput, Input, InputType, Manifest, Output, equal, svg_icon,
};
use serde::Deserialize;
use serde_json::Value;

use payload::{Bucket, Webhook};

mod payload;

/// The query parameter of the payload URL that carries the token.
pub const TOKEN_PARAM: &str = "token";

/// The events the intake writes, each with what it means: those of the types
/// in [`TYPES`], and `recording.*`, for what has none of its own.
const EVENTS: [(&str, &str); 59] = [
    ("todo.created", "A to-do was created"),
    ("todo.updated", "A to-do's title or content was edited"),
    ("todo.completed", "A to-do was completed"),
    (
        "todo.reopened",
        "A completed to-do was marked as not completed",
    ),
    ("todo.assigned", "Someone was assigned to a to-do"),
    ("todo.archived", "A to-do was archived"),
    ("todo.trashed", "A to-do was put in the trash"),
    ("card.created", "A card was created on a card table"),
    ("card.updated", "A card's title or content was edited"),
    ("card.assigned", "Someone was assigned to a card"),
    ("card.archived", "A card was archived"),
    ("card.trashed", "A card was put in the trash"),
    ("step.created", "A step was added to a card"),
    ("step.updated", "A step's title or content was edited"),
    ("step.assigned", "Someone was assigned to a step"),
    ("step.archived", "A step was archived"),
    ("step.trashed", "A step was put in the trash"),
    ("message.created", "A message was created"),
    ("message.updated", "A message's title or content was edited"),
    ("message.archived", "A message was archived"),
    ("message.trashed", "A message was put in the trash"),
    ("comment.created", "A comment was added to anything"),
    ("comment.updated", "A comment's text was edited"),
    ("comment.archived", "A comment was archived"),
    ("comment.trashed", "A comment was put in the trash"),
    ("document.created", "A document was created"),
    (
        "document.updated",
        "A document's title or content was edited",
    ),
    ("document.archived", "A document was archived"),
    ("document.trashed", "A document was put in the trash"),
    ("upload.created", "A file was uploaded"),
    (
        "upload.updated",
        "An upload's title or description was edited",
    ),
    ("upload.archived", "An upload was archived"),
    ("upload.trashed", "An upload was put in the trash"),
    ("todolist.created", "A to-do list was created"),
    (
        "todolist.updated",
        "A to-do list's title or description was edited",
    ),
    ("todolist.archived", "A to-do list was archived"),
    ("todolist.trashed", "A to-do list was put in the trash"),
    ("schedule_entry.created", "A schedule entry was created"),
    (
        "schedule_entry.updated",
        "A schedule entry's title or description was edited",
    ),
    ("schedule_entry.archived", "A schedule entry was archived"),
    (
        "schedule_entry.trashed",
        "A schedule entry was put in the trash",
    ),
    ("question_answer.created", "A question was answered"),
    (
        "question_answer.updated",
        "An answer to a question was edited",
    ),
    (
        "question_answer.archived",
        "An answer to a question was archived",
    ),
    (
        "question_answer.trashed",
        "An answer to a question was put in the trash",
    ),
    ("question.paused", "An automatic question was paused"),
    ("question.resumed", "A paused question was resumed"),
    (
        "recording.created",
        "Something of a type without events of its own was created: a folder, a question, a linked file, a forwarded email, a client reply",
    ),
    (
        "recording.updated",
        "Something of a type without events of its own was edited",
    ),
    (
        "recording.archived",
        "Something of a type without events of its own was archived",
    ),
    (
        "recording.trashed",
        "Something of a type without events of its own was put in the trash",
    ),
    (
        "recording.restored",
        "Anything was taken out of the archive or the trash",
    ),
    ("recording.deleted", "Anything was deleted for good"),
    (
        "recording.copied",
        "Anything was copied: the payload has the copy",
    ),
    (
        "recording.inserted",
        "Anything was inserted by a copy or move",
    ),
    (
        "recording.activated",
        "Anything became active, by Basecamp's `active` kind",
    ),
    (
        "recording.unassigned",
        "People were only removed from a to-do, a card or a step",
    ),
    (
        "recording.subscribers_changed",
        "The people notified about anything changed",
    ),
    ("recording.publicized", "Anything was given a public link"),
];

/// The types with events of their own: as a `kind` starts, and as the
/// event's name does.
const TYPES: [(&str, &str); 11] = [
    ("todo", "todo"),
    ("kanban_card", "card"),
    ("kanban_step", "step"),
    ("message", "message"),
    ("comment", "comment"),
    ("document", "document"),
    ("upload", "upload"),
    ("todolist", "todolist"),
    ("schedule_entry", "schedule_entry"),
    ("question", "question"),
    ("question_answer", "question_answer"),
];

/// What happened, as a `kind` ends and as the event's name does. The first
/// that fits is taken: `_changed`, which only Basecamp's SDK lists, comes
/// after the longer ones that end so.
const ACTIONS: [(&str, &str); 18] = [
    ("_created", "created"),
    ("_active", "activated"),
    ("_title_updated", "updated"),
    ("_content_updated", "updated"),
    ("_copied", "copied"),
    ("_inserted", "inserted"),
    ("_archived", "archived"),
    ("_unarchived", "restored"),
    ("_trashed", "trashed"),
    ("_untrashed", "restored"),
    ("_deleted", "deleted"),
    ("_publicized", "publicized"),
    ("_completed", "completed"),
    ("_uncompleted", "reopened"),
    ("_paused", "paused"),
    ("_resumed", "resumed"),
    ("_subscribers_changed", "subscribers_changed"),
    ("_changed", "updated"),
];

/// What the intake is.
#[must_use]
pub fn manifest() -> Manifest {
    let manifest = Manifest::new("basecamp", env!("CARGO_PKG_VERSION"))
        .description(
            "To-dos, cards, steps, messages, comments, documents, uploads, to-do lists, schedule \
             entries, answers and anything else in Basecamp projects: created, edited, completed, \
             assigned, archived, trashed, restored and more. Checks a token in the payload URL.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string(
                "token",
                "Token: the webhook's payload URL ends with &token= and this token (letters and \
                 digits, or URL-encoded). Basecamp signs nothing, so the token is only as private \
                 as that URL: anyone with it can post, so keep it secret",
            )
            .secret()
            .required(),
        )
        .input(
            Input::array(
                "projects",
                "Projects: names or ids (empty is every project that has the webhook)",
                InputType::String,
            )
            .placeholder("The Leto Laptop, 2085958498"),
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
    let token = input.input_str("token").unwrap_or_default();
    let sent = input.request.query(TOKEN_PARAM).unwrap_or_default();
    if token.is_empty() || !equal(token.as_bytes(), sent.as_bytes()) {
        return Output::reject("the URL's token parameter does not match the token");
    }
    let Ok(body) = serde_json::from_slice::<Value>(&input.request.body) else {
        return Output::reject("the body is not JSON");
    };
    let Ok(webhook) = Webhook::deserialize(&body) else {
        return Output::ignore("the body is not a Basecamp webhook event");
    };
    let Some(name) = event_name(&webhook) else {
        return Output::accept(Vec::new());
    };
    if !watches(&input.input_strs("projects"), &webhook.recording.bucket) {
        return Output::accept(Vec::new());
    }
    let event = EventOut::new(name, body);
    Output::accept(vec![if webhook.id.is_empty() {
        event
    } else {
        event.dedup_key(format!("event/{}", webhook.id))
    }])
}

/// The event of a body's `kind`: its type's own, else the `recording.*` of
/// what happened, if there is one.
fn event_name(webhook: &Webhook) -> Option<&'static str> {
    let (kind, action) = match webhook.kind.strip_suffix("_assignment_changed") {
        Some(kind) if webhook.assigns() => (kind, "assigned"),
        Some(kind) if webhook.unassigns() => (kind, "unassigned"),
        Some(_) => return None,
        None => ACTIONS
            .iter()
            .find_map(|(end, action)| Some((webhook.kind.strip_suffix(end)?, *action)))?,
    };
    if kind.is_empty() {
        return None;
    }
    TYPES
        .iter()
        .find(|(start, _)| *start == kind)
        .and_then(|(_, noun)| declared(noun, action))
        .or_else(|| declared("recording", action))
}

/// The one of [`EVENTS`] named `noun`.`action`.
fn declared(noun: &str, action: &str) -> Option<&'static str> {
    EVENTS
        .iter()
        .map(|(name, _)| *name)
        .find(|name| name.split_once('.') == Some((noun, action)))
}

/// Whether `projects` has the project `bucket`, by its id or its name in any
/// case, or names none.
fn watches(projects: &[&str], bucket: &Bucket) -> bool {
    let name = bucket.name.to_lowercase();
    projects.is_empty()
        || projects
            .iter()
            .map(|project| project.trim())
            .any(|project| {
                !project.is_empty() && (project == bucket.id || project.to_lowercase() == name)
            })
}

#[cfg(test)]
mod tests;
