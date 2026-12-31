// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Wrike intake: for a Wrike webhook (of an account, a space, or a folder
//! or project), made with Wrike's API, which posts the changes it watches as
//! JSON.
//!
//! Wrike signs its requests (`X-Hook-Signature`) only for a webhook made with
//! a `secret`, and it makes such a webhook only when the URL answers a first
//! request with an `X-Hook-Secret` header computed from that secret. mesher
//! answers every webhook itself, before the intake runs, and cannot send that
//! header. So the webhook is made without `secret`, and its URL carries the
//! registration's token in the query parameter [`TOKEN_PARAM`]: the intake
//! takes a request only when that parameter holds the token. The token is
//! only as private as that URL: anyone who has it can post changes that did
//! not happen. Wrike's check of a webhook made with a `secret` is refused,
//! with a reason that says so.
//!
//! The body is an array of changes, even for a single one. The intake writes
//! one event per change, named after its `eventType` ([`EVENTS`]): its
//! payload is the array cut down to that one change, as Wrike sent it. (Wrike
//! writes some example bodies as the bare object: the intake takes that too,
//! and its payload is then the object.) A type Wrike does not document writes
//! nothing. Wrike's `Folder*` types are also those of projects and spaces.
//!
//! A host takes at most 32 events from one request. Of a request with more
//! changes, the first 32 are written and the rest are not; the answer's
//! reason, which mesher shows with the delivery, says how many there were.
//! Wrike sends nothing for mass actions, so such a request is unlikely.
//!
//! Wrike may deliver a change twice. The key against duplicates is the
//! change's type, its place in the array, and the request's
//! `Idempotency-Key` header, which Wrike sends to tell repeats by; without
//! that header, the SHA-256 HMAC of the change as JSON stands in for it.
//!
//! Wrike's documentation, <https://developers.wrike.com/docs/webhooks>: the
//! API to make a webhook, the event types, a payload of each (this crate's
//! fixtures), secure webhooks, retries and duplicate deliveries. It lists
//! 202, mesher's answer, among the successes.

use mesher_intake_sdk::{
    EventOut, HandleInput, Input, Manifest, Output, equal, hmac_sha256_hex, svg_icon,
};
use serde_json::Value;

/// The query parameter of the webhook's URL that carries the token.
pub const TOKEN_PARAM: &str = "token";

/// The header by which Wrike tells a request delivered again.
pub const ID_HEADER: &str = "Idempotency-Key";

/// The `requestType` of the request that checks the URL of a webhook made
/// with a `secret`.
const SECRET_CHECK: &str = "WebHook secret verification";

/// The most events one answer may carry.
const MAX_EVENTS: usize = 32;

/// The most bytes of an [`ID_HEADER`] used as it is: with a type and a place
/// it stays under the 255 of a key.
const MAX_ID: usize = 200;

/// Every event type Wrike documents: its `eventType`, the name of the event
/// the intake writes for it, and what it means.
pub const EVENTS: [(&str, &str, &str); 45] = [
    (
        "TaskCreated",
        "task.created",
        "A task was created (a request form submitted included)",
    ),
    ("TaskDeleted", "task.deleted", "A task was deleted"),
    (
        "TaskTitleChanged",
        "task.title_changed",
        "A task's title changed",
    ),
    (
        "TaskImportanceChanged",
        "task.priority_changed",
        "A task's importance changed",
    ),
    (
        "TaskStatusChanged",
        "task.status_changed",
        "A task's status changed",
    ),
    (
        "TaskDatesChanged",
        "task.dates_changed",
        "A task's start or finish date, duration or work on weekends changed",
    ),
    (
        "TaskParentsAdded",
        "task.parents_added",
        "A parent folder, project or space was added to a task",
    ),
    (
        "TaskParentsRemoved",
        "task.parents_removed",
        "A task was removed from a folder, project or space",
    ),
    (
        "TaskResponsiblesAdded",
        "task.assigned",
        "Someone was assigned to a task",
    ),
    (
        "TaskResponsiblesRemoved",
        "task.unassigned",
        "Someone was unassigned from a task",
    ),
    ("TaskSharedsAdded", "task.shared", "A task was shared"),
    ("TaskSharedsRemoved", "task.unshared", "A task was unshared"),
    (
        "TaskDescriptionChanged",
        "task.description_changed",
        "A task's description changed (sent about 5 minutes later)",
    ),
    (
        "TaskCustomFieldChanged",
        "task.custom_field_changed",
        "A custom field of a task changed",
    ),
    (
        "AttachmentAdded",
        "attachment.created",
        "An attachment was added to a task or its comments",
    ),
    (
        "AttachmentDeleted",
        "attachment.deleted",
        "An attachment was deleted from a task or its comments",
    ),
    (
        "CommentAdded",
        "comment.created",
        "A comment was added to a task",
    ),
    (
        "CommentDeleted",
        "comment.deleted",
        "A comment on a task was deleted",
    ),
    (
        "CreateFromBlueprintCompleted",
        "blueprint.completed",
        "A task, folder or project was created from a blueprint",
    ),
    (
        "TimelogChanged",
        "timelog.changed",
        "A time log record was added, updated or removed",
    ),
    (
        "FolderCreated",
        "folder.created",
        "A folder, project or space was created",
    ),
    (
        "FolderDeleted",
        "folder.deleted",
        "A folder, project or space was deleted",
    ),
    (
        "FolderTitleChanged",
        "folder.title_changed",
        "A folder's, project's or space's title changed",
    ),
    (
        "FolderParentsAdded",
        "folder.parents_added",
        "A folder or project was added to a folder, project or space",
    ),
    (
        "FolderParentsRemoved",
        "folder.parents_removed",
        "A folder or project was removed from a folder",
    ),
    (
        "FolderSharedsAdded",
        "folder.shared",
        "A folder, project or space was shared",
    ),
    (
        "FolderSharedsRemoved",
        "folder.unshared",
        "A folder, project or space was unshared",
    ),
    (
        "FolderDescriptionChanged",
        "folder.description_changed",
        "A folder's or project's description changed",
    ),
    (
        "FolderCommentAdded",
        "folder_comment.created",
        "A comment was added to a folder or project",
    ),
    (
        "FolderCommentDeleted",
        "folder_comment.deleted",
        "A comment on a folder or project was deleted",
    ),
    (
        "FolderAttachmentAdded",
        "folder_attachment.created",
        "An attachment was added to a folder or project",
    ),
    (
        "FolderAttachmentDeleted",
        "folder_attachment.deleted",
        "An attachment was removed from a folder or project",
    ),
    (
        "FolderCustomFieldChanged",
        "folder.custom_field_changed",
        "A custom field of a folder or project changed",
    ),
    (
        "ProjectDatesChanged",
        "project.dates_changed",
        "A project's start or end date changed",
    ),
    (
        "ProjectOwnersAdded",
        "project.owners_added",
        "An owner was assigned to a project",
    ),
    (
        "ProjectOwnersRemoved",
        "project.owners_removed",
        "An owner was unassigned from a project",
    ),
    (
        "ProjectStatusChanged",
        "project.status_changed",
        "A project's status changed",
    ),
    (
        "TaskApprovalStatusChanged",
        "task.approval_status_changed",
        "The status of a task's approval changed",
    ),
    (
        "TaskApprovalDecisionChanged",
        "task.approval_decision_changed",
        "Someone gave a decision on a task's approval",
    ),
    (
        "TaskApprovalDecisionReset",
        "task.approval_decision_reset",
        "An earlier decision on a task's approval was reset",
    ),
    (
        "FolderApprovalStatusChanged",
        "folder.approval_status_changed",
        "The status of a folder's or project's approval changed",
    ),
    (
        "FolderApprovalDecisionChanged",
        "folder.approval_decision_changed",
        "The decision on a folder's or project's approval changed",
    ),
    (
        "FolderApprovalDecisionReset",
        "folder.approval_decision_reset",
        "An earlier decision on a folder's or project's approval was reset",
    ),
    (
        "WorkItemTypeChanged",
        "work_item.type_changed",
        "A work item was changed to another type",
    ),
    (
        "ImportFromFileCompleted",
        "import.completed",
        "An import from an Excel or Microsoft Project file was completed",
    ),
];

/// What the intake is.
#[must_use]
pub fn manifest() -> Manifest {
    let manifest = Manifest::new("wrike", env!("CARGO_PKG_VERSION"))
        .description(
            "Wrike tasks, folders, projects, comments, attachments, approvals and time logs \
             created, changed or deleted. Checks a token in the webhook's URL.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string(
                "token",
                "Token: the webhook's hookUrl ends with &token= and this token (letters and \
                 digits, or URL-encoded). The token is only as private as that URL: anyone with \
                 it can post, so keep it secret",
            )
            .secret()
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
    let token = input.input_str("token").unwrap_or_default();
    let sent = request.query(TOKEN_PARAM).unwrap_or_default();
    if token.is_empty() || !equal(token.as_bytes(), sent.as_bytes()) {
        return Output::reject("the URL's token parameter does not match the token");
    }
    let Ok(body) = serde_json::from_slice::<Value>(&request.body) else {
        return Output::reject("the body is not JSON");
    };
    if body["requestType"] == SECRET_CHECK {
        return Output::reject(
            "Wrike checks a webhook made with a secret, which mesher cannot answer: create the \
             webhook without the secret parameter",
        );
    }
    let id = request.header(ID_HEADER).unwrap_or_default();
    let mut events: Vec<EventOut> = match body {
        Value::Array(items) => items
            .into_iter()
            .enumerate()
            .filter_map(|(place, item)| {
                let (name, key) = event(&item, place, id)?;
                Some(EventOut::new(name, Value::Array(vec![item])).dedup_key(key))
            })
            .collect(),
        Value::Object(_) => event(&body, 0, id)
            .map(|(name, key)| EventOut::new(name, body).dedup_key(key))
            .into_iter()
            .collect(),
        _ => return Output::ignore("the body is not a list of Wrike events"),
    };
    let found = events.len();
    events.truncate(MAX_EVENTS);
    let mut output = Output::accept(events);
    if found > MAX_EVENTS {
        output.reason =
            format!("the request holds {found} events: only the first {MAX_EVENTS} are written");
    }
    output
}

/// The name and the key against duplicates of the event of `item`, the
/// change at `place` in a request with the [`ID_HEADER`] `id`; none for a
/// type Wrike does not document.
fn event(item: &Value, place: usize, id: &str) -> Option<(&'static str, String)> {
    let kind = item["eventType"].as_str()?;
    let (kind, name, _) = EVENTS.into_iter().find(|(known, ..)| *known == kind)?;
    let key = if id.is_empty() || id.len() > MAX_ID {
        let hash = hmac_sha256_hex(kind.as_bytes(), item.to_string().as_bytes());
        format!("{kind}/{place}/{hash}")
    } else {
        format!("{kind}/{place}/{id}")
    };
    Some((name, key))
}

#[cfg(test)]
mod tests;
