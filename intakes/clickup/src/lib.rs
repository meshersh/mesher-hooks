// Copyright 2027 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The ClickUp intake: for a webhook made with ClickUp's API. It takes a
//! request whose `X-Signature` is the hex HMAC-SHA256 of the body under the
//! webhook's secret, which ClickUp returns when the webhook is created.
//!
//! The body's `event` says what happened, and each one the intake knows becomes
//! one event: a task created, updated, deleted, given another status,
//! priority, due date or time estimate, assigned, tagged, moved or with time
//! tracked on it; a comment on a task posted or edited; and a list, folder,
//! space, goal or key result (a goal's target) created, updated or deleted.
//! The event's payload is the body exactly as ClickUp sent it; the intake only
//! names the event. An assignee change with no assignee added, a tag change
//! with no tag added and any other event is accepted and writes nothing.
//!
//! ClickUp sends one change as several requests. With almost every specific
//! task event (`taskStatusUpdated`, `taskCommentPosted`, ...) comes a
//! `taskUpdated`, so `task.updated` comes with them; a new task sends a
//! `taskStatusUpdated` too, whose `before.status` is `null`.
//!
//! The dedup key is ClickUp's own idempotency key,
//! `{webhook_id}:{history_item_id}`, and the event's name, as the requests of
//! one change share their history item. An edited comment keeps the history
//! item of the comment posted, so `comment.updated`, and the `task.updated`
//! that comes with it, also have a digest of the comment. A body with no
//! history items is keyed by the id of what was created or deleted. One that
//! says only that a folder, space, goal or key result was updated has nothing
//! to tell it from the next, so its event has no key.
//!
//! ClickUp's documentation:
//! - <https://developer.clickup.com/docs/webhooks>: the events, the body and
//!   the idempotency key.
//! - <https://developer.clickup.com/docs/webhooksignature>: `X-Signature`.
//! - <https://developer.clickup.com/docs/webhooktaskpayloads>,
//!   <https://developer.clickup.com/docs/webhooklistpayloads>,
//!   <https://developer.clickup.com/docs/webhookfolderpayloads>,
//!   <https://developer.clickup.com/docs/webhookspacepayloads> and
//!   <https://developer.clickup.com/docs/webhookgoaltargetpayloads>: an
//!   example of each body (this crate's fixtures), and which events come
//!   together.
//! - <https://developer.clickup.com/reference/createwebhook>: making a
//!   webhook, and the secret in the answer.

use mesher_intake_sdk::{
    EventOut, HandleInput, Input, Manifest, Output, hmac_sha256_hex, svg_icon, valid_hmac_sha256,
};
use serde::Deserialize;
use serde_json::Value;

use payload::{HistoryItem, Webhook};

mod payload;

/// The header with the body's signature.
pub const SIGNATURE_HEADER: &str = "X-Signature";

/// Someone was assigned to a task.
const TASK_ASSIGNED: &str = "task.assigned";
/// A tag was added to a task.
const TASK_LABELED: &str = "task.labeled";
/// A comment was posted on a task.
const COMMENT_CREATED: &str = "comment.created";

/// ClickUp's events, each with the event the intake writes for it and what
/// that means.
const EVENTS: [(&str, &str, &str); 28] = [
    ("taskCreated", "task.created", "A task was created"),
    (
        "taskUpdated",
        "task.updated",
        "Anything about a task changed; it also comes with most of the other task and comment events",
    ),
    ("taskDeleted", "task.deleted", "A task was deleted"),
    (
        "taskStatusUpdated",
        "task.status_changed",
        "A task moved to another status, or got its first one when it was created",
    ),
    (
        "taskPriorityUpdated",
        "task.priority_changed",
        "A task's priority was set or changed",
    ),
    (
        "taskAssigneeUpdated",
        TASK_ASSIGNED,
        "Someone was assigned to a task",
    ),
    (
        "taskDueDateUpdated",
        "task.due_date_changed",
        "A task's due date was set or changed",
    ),
    ("taskTagUpdated", TASK_LABELED, "A tag was added to a task"),
    (
        "taskMoved",
        "task.moved",
        "A task was moved to another list",
    ),
    (
        "taskTimeEstimateUpdated",
        "task.time_estimate_changed",
        "A task's time estimate was set or changed",
    ),
    (
        "taskTimeTrackedUpdated",
        "task.time_tracked",
        "Time tracked on a task was added, changed or deleted",
    ),
    (
        "taskCommentPosted",
        COMMENT_CREATED,
        "A comment was posted on a task",
    ),
    (
        "taskCommentUpdated",
        "comment.updated",
        "A comment on a task was edited",
    ),
    ("listCreated", "list.created", "A list was created"),
    ("listUpdated", "list.updated", "A list was changed"),
    ("listDeleted", "list.deleted", "A list was deleted"),
    ("folderCreated", "folder.created", "A folder was created"),
    ("folderUpdated", "folder.updated", "A folder was changed"),
    ("folderDeleted", "folder.deleted", "A folder was deleted"),
    ("spaceCreated", "space.created", "A space was created"),
    (
        "spaceUpdated",
        "space.updated",
        "A space was changed; it also comes when a list or folder is made in it, a folder in it is deleted or a task moved",
    ),
    ("spaceDeleted", "space.deleted", "A space was deleted"),
    ("goalCreated", "goal.created", "A goal was created"),
    ("goalUpdated", "goal.updated", "A goal was changed"),
    ("goalDeleted", "goal.deleted", "A goal was deleted"),
    (
        "keyResultCreated",
        "key_result.created",
        "A goal's target (key result) was created",
    ),
    (
        "keyResultUpdated",
        "key_result.updated",
        "A goal's target (key result) was changed",
    ),
    (
        "keyResultDeleted",
        "key_result.deleted",
        "A goal's target (key result) was deleted",
    ),
];

/// What the intake is.
#[must_use]
pub fn manifest() -> Manifest {
    let manifest = Manifest::new("clickup", env!("CARGO_PKG_VERSION"))
        .description(
            "ClickUp tasks created, updated, assigned, moved, tagged and deleted, their status, \
             priority, dates and time, comments on them, and lists, folders, spaces, goals and key \
             results. Checks X-Signature.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string(
                "secret",
                "Secret of the ClickUp webhook: webhook.secret in the answer that created it",
            )
            .from_provider()
            .required(),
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
    let secret = input.input_str("secret").unwrap_or_default();
    if secret.is_empty() {
        return Output::reject("no secret is set");
    }
    let Some(signature) = request.header(SIGNATURE_HEADER) else {
        return Output::reject("X-Signature is missing");
    };
    if !valid_hmac_sha256(secret.as_bytes(), &request.body, signature.trim()) {
        return Output::reject("X-Signature is not the HMAC-SHA256 of the body under the secret");
    }
    let Ok(body) = serde_json::from_slice::<Value>(&request.body) else {
        return Output::reject("the body is not JSON");
    };
    let Ok(webhook) = Webhook::deserialize(&body) else {
        return Output::ignore("the body is not a ClickUp webhook event");
    };
    let Some((_, name, _)) = EVENTS.iter().find(|(event, ..)| *event == webhook.event) else {
        return Output::accept(Vec::new());
    };
    // ClickUp sends one event for an assignee or a tag added and removed.
    let happened = match *name {
        TASK_ASSIGNED => webhook.history_items.iter().any(HistoryItem::assigns),
        TASK_LABELED => webhook.history_items.iter().any(HistoryItem::tags),
        _ => true,
    };
    if !happened {
        return Output::accept(Vec::new());
    }
    let key = dedup_key(&webhook, name);
    Output::accept(vec![EventOut::new(*name, body).dedup_key(key)])
}

/// The dedup key of the event `name`; empty when the body has nothing that
/// tells this change from the next.
fn dedup_key(webhook: &Webhook, name: &str) -> String {
    let id = &webhook.from;
    if let Some(item) = webhook.history_items.iter().find(|i| !i.id.is_empty()) {
        let key = format!("{id}:{}:{name}", item.id);
        // Every edit of a comment has the history item, and its date, of the
        // comment posted: only what the comment says tells them apart.
        return if item.comment.is_null() || name == COMMENT_CREATED {
            key
        } else {
            format!("{key}:{}", digest(&item.comment))
        };
    }
    let once = name.ends_with(".created") || name.ends_with(".deleted");
    match webhook.resource_id() {
        Some(resource) if once => format!("{id}:{resource}:{name}"),
        _ => String::new(),
    }
}

/// A digest of `value`, for a dedup key: its HMAC-SHA256 under an empty key.
fn digest(value: &Value) -> String {
    hmac_sha256_hex(b"", value.to_string().as_bytes())
}

#[cfg(test)]
mod tests;
