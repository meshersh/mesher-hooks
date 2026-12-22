// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Basecamp hook: for a webhook of a Basecamp project, which posts JSON
//! to its payload URL whenever something in the project changes.
//!
//! Basecamp documents no signature and no custom headers for these requests:
//! a webhook is a payload URL and the types it is about. So the payload URL
//! carries the registration's token in the query parameter [`TOKEN_PARAM`],
//! and the hook takes a request only when that parameter holds the token.
//! The token is only as private as that URL. Everyone in the project who can
//! use webhooks can list them, payload URLs included.
//!
//! The body's `kind` says what happened, as `<type>_<action>`. The hook
//! writes one event for a to-do created, edited, completed, reopened,
//! assigned, archived or trashed; a card created, edited, assigned, archived
//! or trashed; and a message, comment, document, upload, to-do list, schedule
//! entry or answer to a question created. The event's payload is the body
//! exactly as Basecamp sent it; the hook only names the event. A registration
//! may take only some projects. Any other kind, and an assignment change that
//! only removes people, is accepted and writes nothing.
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
//!   how the kinds of `Question::Answer` and `Schedule::Entry` are spelled
//!   (`question_answer_created`, `schedule_entry_created`).

use mesher_hook_sdk::{EventOut, HandleInput, Input, InputType, Manifest, Output, equal, svg_icon};
use serde::Deserialize;
use serde_json::Value;

use payload::{Bucket, Webhook};

mod payload;

/// The query parameter of the payload URL that carries the token.
pub const TOKEN_PARAM: &str = "token";

/// The events the hook writes, each with what it means.
const EVENTS: [(&str, &str); 19] = [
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
    ("message.created", "A message was created"),
    ("comment.created", "A comment was added to anything"),
    ("document.created", "A document was created"),
    ("upload.created", "A file was uploaded"),
    ("todolist.created", "A to-do list was created"),
    ("schedule_entry.created", "A schedule entry was created"),
    ("question_answer.created", "A question was answered"),
];

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    let manifest = Manifest::new("basecamp", env!("CARGO_PKG_VERSION"))
        .description(
            "To-dos and cards created, edited, assigned, completed, archived and trashed, and new \
             messages, comments, documents, uploads, to-do lists, schedule entries and answers in \
             Basecamp projects. Checks a token in the payload URL.",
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

/// The event of a body's `kind`, if the hook reports it.
fn event_name(webhook: &Webhook) -> Option<&'static str> {
    Some(match webhook.kind.as_str() {
        "todo_created" => "todo.created",
        "todo_title_updated" | "todo_content_updated" => "todo.updated",
        "todo_completed" => "todo.completed",
        "todo_uncompleted" => "todo.reopened",
        "todo_assignment_changed" if webhook.assigns() => "todo.assigned",
        "todo_archived" => "todo.archived",
        "todo_trashed" => "todo.trashed",
        "kanban_card_created" => "card.created",
        "kanban_card_title_updated" | "kanban_card_content_updated" => "card.updated",
        "kanban_card_assignment_changed" if webhook.assigns() => "card.assigned",
        "kanban_card_archived" => "card.archived",
        "kanban_card_trashed" => "card.trashed",
        "message_created" => "message.created",
        "comment_created" => "comment.created",
        "document_created" => "document.created",
        "upload_created" => "upload.created",
        "todolist_created" => "todolist.created",
        "schedule_entry_created" => "schedule_entry.created",
        "question_answer_created" => "question_answer.created",
        _ => return None,
    })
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
