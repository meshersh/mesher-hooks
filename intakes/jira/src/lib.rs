// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The jira intake, for Jira Cloud. It takes a Jira admin webhook, signed in
//! `X-Hub-Signature`, and a Jira Automation rule's "Send web request", which
//! cannot sign and sends the registration's secret as a bearer token. Of the
//! issues and comments they carry, it keeps those assigned to one of the
//! registration's assignees and touched by one of its actors, filtered by
//! project, label, changed field and comment keyword, and writes an event
//! for each. The event's payload is the body exactly as Jira sent it, for the
//! routes' tools and workflows to read; the intake only names the event.
//! A body that is not JSON, or not of the shape Jira sends (a known field of
//! the wrong type), is refused.
//!
//! The webhook's other events ([`ENTITIES`]) are written too: worklogs,
//! attachments, issue links, sprints, versions, projects and boards. Their
//! bodies hold no issue to filter on, so assignees, actors, labels and
//! fields do not narrow them; `projects` narrows a project's own events, and
//! `ignore` leaves out what an ignored account did, where the body names it.
//! The site's administration (issue types, filters, users, issue properties
//! and system options) writes nothing.
//!
//! An update writes `jira.issue.updated`, and besides it one event for each
//! of what it did that a team routes on: the issue assigned, moved to
//! another status or given another priority. Those this intake reads from the update's `changelog.items`
//! (<https://developer.atlassian.com/cloud/jira/platform/webhooks/>, "Webhook
//! payload"; each item a `ChangeDetails` of the REST API), by `fieldId` (else
//! `field`) and its new value. The webhooks page shows no change of these
//! fields; Atlassian's Jira events reference does
//! (<https://developer.atlassian.com/platform/forge/events-reference/jira/>,
//! "Issue updated" and "Issue assigned"): their `field` and `fieldId` are
//! `assignee`, `status` and `priority`; status and priority carry their new
//! label in `toString`, while an assignee's `toString` is `null` and its
//! new account id is in `to`. A registration's `fields` narrows these events
//! as it does the update. Each of the events of one update has the whole
//! body as its payload.
//!
//! 2.0.0 dropped the `site` input: it only named the issue's link in the
//! event's text, and a host drops the value a registration kept for it.

mod adf;
mod payload;

use mesher_intake_sdk::{
    EventOut, HandleInput, Input, InputType, Manifest, Output, equal, svg_icon, valid_hmac_sha256,
};
use serde_json::Value;

use crate::payload::{Issue, Payload, Person};

/// An Automation rule sent an issue.
pub const ISSUE_SENT: &str = "jira.issue.sent";
/// An issue was created.
pub const ISSUE_CREATED: &str = "jira.issue.created";
/// An issue was updated.
pub const ISSUE_UPDATED: &str = "jira.issue.updated";
/// An issue was deleted.
pub const ISSUE_DELETED: &str = "jira.issue.deleted";
/// A comment was added to an issue.
pub const COMMENT_CREATED: &str = "jira.comment.created";
/// A comment on an issue was edited.
pub const COMMENT_UPDATED: &str = "jira.comment.updated";
/// A comment on an issue was deleted.
pub const COMMENT_DELETED: &str = "jira.comment.deleted";
/// A version was merged into another.
pub const VERSION_MERGED: &str = "jira.version.merged";
/// An issue was assigned to someone.
pub const ISSUE_ASSIGNED: &str = "jira.issue.assigned";
/// An issue moved to another status.
pub const ISSUE_STATUS_CHANGED: &str = "jira.issue.status_changed";
/// An issue was given another priority.
pub const ISSUE_PRIORITY_CHANGED: &str = "jira.issue.priority_changed";

/// What an update did that has its own event: the changed field and the
/// event.
const CHANGES: [(&str, &str); 3] = [
    ("assignee", ISSUE_ASSIGNED),
    ("status", ISSUE_STATUS_CHANGED),
    ("priority", ISSUE_PRIORITY_CHANGED),
];

/// The webhook events about something else than an issue or its comments:
/// the body's `webhookEvent`, the event it is and what that means, as
/// <https://developer.atlassian.com/cloud/jira/platform/webhooks/> lists
/// them.
pub const ENTITIES: [(&str, &str, &str); 30] = [
    (
        "issuelink_created",
        "jira.issue_link.created",
        "Two issues were linked",
    ),
    (
        "issuelink_deleted",
        "jira.issue_link.deleted",
        "A link between two issues was removed",
    ),
    (
        "worklog_created",
        "jira.worklog.created",
        "Work was logged on an issue",
    ),
    (
        "worklog_updated",
        "jira.worklog.updated",
        "Work logged on an issue was edited",
    ),
    (
        "worklog_deleted",
        "jira.worklog.deleted",
        "Work logged on an issue was deleted",
    ),
    (
        "attachment_created",
        "jira.attachment.created",
        "A file was attached to an issue",
    ),
    (
        "attachment_deleted",
        "jira.attachment.deleted",
        "A file attached to an issue was deleted",
    ),
    (
        "sprint_created",
        "jira.sprint.created",
        "A sprint was created",
    ),
    (
        "sprint_updated",
        "jira.sprint.updated",
        "A sprint was changed",
    ),
    (
        "sprint_started",
        "jira.sprint.started",
        "A sprint was started",
    ),
    ("sprint_closed", "jira.sprint.closed", "A sprint was closed"),
    (
        "sprint_deleted",
        "jira.sprint.deleted",
        "A sprint was deleted",
    ),
    (
        "jira:version_created",
        "jira.version.created",
        "A version of a project was created",
    ),
    (
        "jira:version_updated",
        "jira.version.updated",
        "A version was changed",
    ),
    (
        "jira:version_released",
        "jira.version.released",
        "A version was released",
    ),
    (
        "jira:version_unreleased",
        "jira.version.unreleased",
        "A version was marked as not released",
    ),
    (
        "jira:version_moved",
        "jira.version.moved",
        "A version was moved in the order of versions",
    ),
    (
        "jira:version_merged",
        "jira.version.merged",
        "A version was merged into another",
    ),
    (
        "jira:version_deleted",
        "jira.version.deleted",
        "A version was deleted",
    ),
    (
        "project_created",
        "jira.project.created",
        "A project was created",
    ),
    (
        "project_updated",
        "jira.project.updated",
        "A project was changed",
    ),
    (
        "project_archived",
        "jira.project.archived",
        "A project was archived",
    ),
    (
        "project_soft_deleted",
        "jira.project.trashed",
        "A project was moved to the trash",
    ),
    (
        "project_deleted",
        "jira.project.deleted",
        "A project was deleted",
    ),
    (
        "project_restored_archived",
        "jira.project.restored",
        "A project was taken out of the archive or the trash",
    ),
    (
        "project_restored_deleted",
        "jira.project.restored",
        "A project was taken out of the archive or the trash",
    ),
    ("board_created", "jira.board.created", "A board was created"),
    ("board_updated", "jira.board.updated", "A board was changed"),
    (
        "board_configuration_changed",
        "jira.board.configuration_changed",
        "A board's configuration was changed",
    ),
    ("board_deleted", "jira.board.deleted", "A board was deleted"),
];

/// How close, in milliseconds, two sends of one issue must be for the second
/// to count as a double click.
const SEND_WINDOW: i64 = 10_000;
/// The most bytes of a key against duplicates.
const MAX_KEY: usize = 255;

/// What the intake is.
#[must_use]
pub fn manifest() -> Manifest {
    let ids = "5b10ac8d82e05b22cc7d4ef5";
    let manifest = Manifest::new("jira", env!("CARGO_PKG_VERSION"))
        .description(
            "Jira Cloud issues, comments, worklogs, attachments, issue links, sprints, versions, \
             projects and boards, from an admin webhook (checks X-Hub-Signature), or issues from \
             an Automation rule's Send web request (checks a bearer token).",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string(
                "webhookSecret",
                "Secret (the webhook's secret, or the rule's Authorization: Bearer token)",
            )
            .secret()
            .required(),
        )
        .input(
            Input::array(
                "assignees",
                "Assignees: Jira account ids; the issue must be assigned to one (only issues and \
                 their comments are narrowed)",
                InputType::String,
            )
            .placeholder(ids)
            .required(),
        )
        .input(
            Input::array(
                "actors",
                "Actors: Jira account ids; one must have run the rule, changed the issue or \
                 commented (only issues and their comments are narrowed)",
                InputType::String,
            )
            .placeholder(ids)
            .required(),
        )
        .input(
            Input::array(
                "projects",
                "Project keys, such as ABC (empty is every project; only issues, their comments and \
                 projects are narrowed)",
                InputType::String,
            )
            .placeholder("ABC, OPS"),
        )
        .input(
            Input::array(
                "labels",
                "Labels; the issue must have one (empty is any issue)",
                InputType::String,
            )
            .placeholder("bug, backend"),
        )
        .input(
            Input::array(
                "ignore",
                "Ignore: Jira account ids whose own changes and comments never fire, such as the \
                 agent's",
                InputType::String,
            )
            .placeholder("712020:5c8f3d2a-9b1e-4c6d-8f7a-2e4b6d8a0c1f"),
        )
        .input(
            Input::array(
                "fields",
                "Changed fields; an update must change one (empty is any change)",
                InputType::String,
            )
            .placeholder("status, assignee"),
        )
        .input(
            Input::array(
                "commentKeywords",
                "Comment keywords; a comment must contain one (empty is any comment)",
                InputType::String,
            )
            .placeholder("/agent"),
        )
        .event(
            ISSUE_SENT,
            "An Automation rule sent an issue, such as from a manual \"Send web request\" action",
        )
        .event(ISSUE_CREATED, "An issue was created")
        .event(
            ISSUE_UPDATED,
            "An issue was updated; the payload says what changed",
        )
        .event(ISSUE_DELETED, "An issue was deleted")
        .event(COMMENT_CREATED, "A comment was added to an issue")
        .event(COMMENT_UPDATED, "A comment on an issue was edited")
        .event(COMMENT_DELETED, "A comment on an issue was deleted");
    with_entities(with_update_events(manifest))
}

/// `manifest` with the events of what an update did.
fn with_update_events(manifest: Manifest) -> Manifest {
    manifest
        .event(
            ISSUE_ASSIGNED,
            "An issue was assigned to someone (also sent as jira.issue.updated)",
        )
        .event(
            ISSUE_STATUS_CHANGED,
            "An issue moved to another status, such as In Progress (also sent as \
             jira.issue.updated)",
        )
        .event(
            ISSUE_PRIORITY_CHANGED,
            "An issue was given another priority (also sent as jira.issue.updated)",
        )
}

/// `manifest` with the events of [`ENTITIES`]: a project taken out of the
/// archive and out of the trash is one.
fn with_entities(manifest: Manifest) -> Manifest {
    ENTITIES
        .iter()
        .fold(manifest, |manifest, (_, name, description)| {
            if manifest.events.iter().any(|event| event.name == *name) {
                manifest
            } else {
                manifest.event(*name, *description)
            }
        })
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    if let Some(reason) = authentic(input) {
        return Output::reject(reason);
    }
    // The server takes an empty list as set; without them every issue Jira
    // sends would pass.
    for name in ["assignees", "actors"] {
        if list(input, name).iter().all(|id| id.is_empty()) {
            return Output::reject(format!(
                "the registration's {name} is empty: give at least one Jira account id"
            ));
        }
    }
    let Some(p) = payload::parse(&input.request.body) else {
        return Output::reject("the body is not JSON");
    };
    if let Some((_, name, _)) = ENTITIES
        .iter()
        .find(|(event, _, _)| *event == p.webhook_event)
    {
        return Output::accept(entity_event(input, name).into_iter().collect());
    }
    let Some((name, issue)) = event_name(&p) else {
        return Output::accept(Vec::new());
    };
    if !wanted(input, &p, issue, name) {
        return Output::accept(Vec::new());
    }
    let mut out = EventOut::new(name, Value::Null);
    let id = input
        .request
        .header("X-Atlassian-Webhook-Identifier")
        .unwrap_or_default();
    match id {
        id if !id.is_empty() && id.len() <= MAX_KEY => out = out.dedup_key(id),
        // A rule sends no identifier, so a double click would make two
        // tasks; the issue and the window of Jira's timestamp make one key.
        _ if name == ISSUE_SENT && p.timestamp > 0 => {
            let key = &issue.key[..issue.key.floor_char_boundary(200)];
            out = out.dedup_key(format!("sent:{key}:{}", p.timestamp / SEND_WINDOW));
        }
        _ => {}
    }
    let mut events = vec![out];
    if name == ISSUE_UPDATED {
        for name in changed(&p, &list(input, "fields")) {
            let mut out = EventOut::new(name, Value::Null);
            let key = format!("{id}/{name}");
            if !id.is_empty() && key.len() <= MAX_KEY {
                out = out.dedup_key(key);
            }
            events.push(out);
        }
    }
    // Each event's payload is the whole body: a copy for each but the
    // last, which takes it.
    let mut body = input.request.body_json();
    let last = events.len() - 1;
    for (i, event) in events.iter_mut().enumerate() {
        event.payload = if i == last {
            std::mem::take(&mut body)
        } else {
            body.clone()
        };
    }
    Output::accept(events)
}

/// The event `name` of one of [`ENTITIES`], unless the registration ignores
/// who did it or does not watch the project it is about.
fn entity_event(input: &HandleInput, name: &'static str) -> Option<EventOut> {
    let body = input.request.body_json();
    let text = |at: &str| body.pointer(at).and_then(Value::as_str).unwrap_or_default();
    // An edit's author is who edited it, as a comment's.
    let edited = text("/worklog/updateAuthor/accountId");
    let author = if edited.is_empty() {
        text("/worklog/author/accountId")
    } else {
        edited
    };
    let ignore = list(input, "ignore");
    let ignored = [
        text("/user/accountId"),
        author,
        text("/attachment/author/accountId"),
    ]
    .iter()
    .any(|id| !id.is_empty() && ignore.contains(id));
    let projects = list(input, "projects");
    let project = text("/project/key");
    if ignored || !projects.is_empty() && !project.is_empty() && !contains_fold(&projects, project)
    {
        return None;
    }
    // Jira's own event for a merge is the deletion of the version, with the
    // one it was merged to.
    let merged = ["/mergedTo", "/version/mergedTo"]
        .iter()
        .any(|at| body.pointer(at).is_some_and(|to| !to.is_null()));
    let name = if name == "jira.version.deleted" && merged {
        VERSION_MERGED
    } else {
        name
    };
    let id = input
        .request
        .header("X-Atlassian-Webhook-Identifier")
        .unwrap_or_default();
    let event = EventOut::new(name, body);
    Some(if id.len() <= MAX_KEY {
        event.dedup_key(id)
    } else {
        event
    })
}

/// The events of what an update did besides `jira.issue.updated`.
///
/// Only for the changed fields the registration takes (`fields`, empty is
/// all). A change is found by its `fieldId`, else its `field`, and counts
/// when it has a new value: its `toString`, else, for an assignee (whose
/// `toString` Atlassian's Jira events reference shows as `null`), the raw
/// `to`. Unassigned, or a field left empty, is none.
fn changed(p: &Payload, fields: &[&str]) -> Vec<&'static str> {
    let items = p
        .changelog
        .as_ref()
        .map_or(&[][..], |changelog| &changelog.items);
    CHANGES
        .iter()
        .filter(|(field, _)| fields.is_empty() || contains_fold(fields, field))
        .filter_map(|(field, name)| {
            let change = items.iter().find(|c| {
                if c.field_id.is_empty() {
                    same_text(&c.field, field)
                } else {
                    c.field_id == *field
                }
            })?;
            let (to, raw) = (change.to.trim(), change.to_raw.trim());
            // Unassigned, or a field left empty: no new value at all.
            let new_value = !to.is_empty() || (*field == "assignee" && !raw.is_empty());
            new_value.then_some(*name)
        })
        .collect()
}

/// Why a request is not genuine, or none. A Jira webhook signs its body; an
/// Automation rule cannot, so it sends the secret itself.
fn authentic(input: &HandleInput) -> Option<&'static str> {
    let secret = input.input_str("webhookSecret").unwrap_or_default();
    if secret.is_empty() {
        return Some("the registration has no secret");
    }
    let request = &input.request;
    let signature = request.header("X-Hub-Signature").unwrap_or_default();
    if !signature.is_empty() {
        return match signature.strip_prefix("sha256=") {
            Some(hex) if valid_hmac_sha256(secret.as_bytes(), &request.body, hex) => None,
            _ => Some("X-Hub-Signature does not match the webhook secret"),
        };
    }
    let bearer = format!("Bearer {secret}");
    let given = request.header("Authorization").unwrap_or_default();
    if !equal(bearer.as_bytes(), given.as_bytes()) {
        return Some(
            "neither an X-Hub-Signature nor an Authorization: Bearer header with the secret",
        );
    }
    None
}

/// The text items of the array input `name`: an item that is not text is "",
/// and anything but an array none.
fn list<'a>(input: &'a HandleInput, name: &str) -> Vec<&'a str> {
    input
        .inputs
        .get(name)
        .and_then(Value::as_array)
        .map_or_else(Vec::new, |items| {
            items
                .iter()
                .map(|item| item.as_str().unwrap_or_default())
                .collect()
        })
}

/// The event a body stands for and its issue, or none for one of no
/// interest.
fn event_name(p: &Payload) -> Option<(&'static str, &Issue)> {
    let issue = p.issue.as_ref().filter(|issue| !issue.key.is_empty())?;
    let name = match p.webhook_event.as_str() {
        // A comment added, edited or deleted is also sent as an update that
        // changes nothing; the comment's own event stands for it, so taking
        // both would start two tasks.
        "jira:issue_updated" if !p.issue_event_type.starts_with("issue_comment") => ISSUE_UPDATED,
        "jira:issue_created" => ISSUE_CREATED,
        "jira:issue_deleted" => ISSUE_DELETED,
        "comment_created" => COMMENT_CREATED,
        "comment_updated" => COMMENT_UPDATED,
        "comment_deleted" => COMMENT_DELETED,
        // An Automation rule's "Work item data (Jira format)". Not its
        // "(Automation format)", the bare issue: it names nobody who acted.
        "" => ISSUE_SENT,
        _ => return None,
    };
    Some((name, issue))
}

/// Whether an issue passes the registration's filters.
fn wanted(input: &HandleInput, p: &Payload, issue: &Issue, name: &str) -> bool {
    let author = p.comment.as_ref().and_then(|comment| {
        if name == COMMENT_UPDATED {
            comment.update_author.as_ref()
        } else {
            comment.author.as_ref()
        }
    });
    let acting = [p.user.as_ref(), author];
    // Before actors: an agent working in Jira as one of them would otherwise
    // start a task with each of its own comments.
    if matches(&list(input, "ignore"), &acting) {
        return false;
    }
    let projects = list(input, "projects");
    if !projects.is_empty() && !contains_fold(&projects, project_key(issue)) {
        return false;
    }
    let labels = list(input, "labels");
    if !labels.is_empty()
        && !issue
            .fields
            .labels
            .iter()
            .any(|l| contains_fold(&labels, l))
    {
        return false;
    }
    let fields = list(input, "fields");
    // The events of an update's own changes are filtered with it.
    if !fields.is_empty()
        && name == ISSUE_UPDATED
        && !p.changelog.as_ref().is_some_and(|changelog| {
            changelog
                .items
                .iter()
                .any(|c| contains_fold(&fields, &c.field))
        })
    {
        return false;
    }
    let keywords = list(input, "commentKeywords");
    if !keywords.is_empty() && name.starts_with("jira.comment.") {
        let body = p
            .comment
            .as_ref()
            .map_or_default(|comment| adf::text(&comment.body).to_lowercase());
        if !keywords
            .iter()
            .any(|k| !k.is_empty() && body.contains(&k.to_lowercase()))
        {
            return false;
        }
    }
    matches(&list(input, "assignees"), &[issue.fields.assignee.as_ref()])
        && matches(&list(input, "actors"), &acting)
}

/// Whether `list` has `s`, in any case.
fn contains_fold(list: &[&str], s: &str) -> bool {
    list.iter().any(|v| same_text(v, s))
}

/// Whether `a` and `b` are equal in any case.
fn same_text(a: &str, b: &str) -> bool {
    a.chars()
        .flat_map(char::to_lowercase)
        .eq(b.chars().flat_map(char::to_lowercase))
}

/// Whether one of the people's account ids is in `want`. Never a display
/// name: two people can share one, and anybody can change theirs.
fn matches(want: &[&str], people: &[Option<&Person>]) -> bool {
    people
        .iter()
        .flatten()
        .any(|u| !u.account_id.is_empty() && want.contains(&u.account_id.as_str()))
}

/// The issue's project key, from its fields or else its key.
fn project_key(issue: &Issue) -> &str {
    match &issue.fields.project {
        Some(project) if !project.key.is_empty() => &project.key,
        _ => issue.key.split_once('-').map_or(&issue.key, |(key, _)| key),
    }
}

#[cfg(test)]
mod tests;
