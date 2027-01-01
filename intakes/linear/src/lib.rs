// Copyright 2027 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Linear intake: for a Linear webhook. It takes a request whose
//! `Linear-Signature` is the hex HMAC-SHA256 of the body under the webhook's
//! signing secret and whose `webhookTimestamp` is within a minute of now, and
//! writes an event for an issue created, assigned, moved to another status,
//! given another priority, added to a cycle, given a label or deleted, or
//! changed in any way; an issue's SLA set, at high risk or breached; a
//! comment on an issue added, edited or deleted; and whatever is created,
//! changed or deleted of the other kinds Linear documents ([`ENTITIES`]):
//! projects, cycles, initiatives, documents, customers and more. Each
//! event's payload is the delivery exactly as Linear sent it, for the
//! routes' tools and workflows to read; the intake only names the event and
//! gives it a dedup key. An issue's update writes `issue.updated`, and one
//! event for each of the changes above it holds, each with the whole
//! delivery. A registration may take only some teams, assignees and labels,
//! only comments with a keyword, and may ignore the changes of some users
//! (such as the agent's own). Teams narrow issues and comments, assignees
//! and labels only issues. Anything else (a comment on a project update, an
//! initiative update or a document; an app's own events) is accepted and
//! writes nothing.
//!
//! Set up a webhook (Settings → API → New webhook, or the `webhookCreate`
//! mutation) with the intake's URL, the data change events to hear about and
//! the `Issue SLA` events, and paste the webhook's signing secret, shown on
//! its detail page.
//!
//! Everything it reads is in Linear's documentation:
//! - <https://linear.app/developers/webhooks.md>: setting a webhook up, the
//!   headers, the data change payload (`action`, `type`, `actor`, `data`,
//!   `url`, `updatedFrom`, `webhookTimestamp`), its example (a comment
//!   created), the other events' payload (`Issue SLA`: its actions `set`,
//!   `highRisk` and `breached`, and `issueData`) and securing webhooks
//!   (`Linear-Signature`, the one-minute window)
//! - the Webhooks schema that page points to, which Linear publishes in its
//!   SDK: <https://github.com/linear/linear/blob/master/packages/sdk/src/schema.graphql>
//!   (`IssueWebhookPayload`, `CommentWebhookPayload`,
//!   `ProjectUpdateWebhookPayload`, `IssueSlaWebhookPayload`, the child and
//!   actor types they hold, `ProjectUpdateHealthType`, and the payload of
//!   each of [`ENTITIES`]), and the event types its webhook client names
//!   (`IssueSLA`, `ProjectUpdate`, `CustomerNeed` for a customer request):
//!   <https://github.com/linear/linear/blob/master/packages/sdk/src/webhooks/types.ts>

use mesher_intake_sdk::{EventOut, HandleInput, Input, InputType, Manifest, Output, svg_icon};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

use payload::{Comment, Entity, Issue, Label, ProjectUpdate, Webhook};

mod auth;
mod payload;

/// An issue was created.
pub const ISSUE_CREATED: &str = "issue.created";
/// An issue changed in any way.
pub const ISSUE_UPDATED: &str = "issue.updated";
/// An issue was assigned to someone.
pub const ISSUE_ASSIGNED: &str = "issue.assigned";
/// An issue moved to another workflow state.
pub const ISSUE_STATUS_CHANGED: &str = "issue.status_changed";
/// An issue was given a label.
pub const ISSUE_LABELED: &str = "issue.labeled";
/// An issue was given another priority.
pub const ISSUE_PRIORITY_CHANGED: &str = "issue.priority_changed";
/// An issue was added to a cycle, or moved to another.
pub const ISSUE_CYCLE_CHANGED: &str = "issue.cycle_changed";
/// An issue was deleted.
pub const ISSUE_DELETED: &str = "issue.deleted";
/// An issue was given an SLA.
pub const ISSUE_SLA_SET: &str = "issue.sla_set";
/// An issue's SLA is at high risk of being breached.
pub const ISSUE_SLA_HIGH_RISK: &str = "issue.sla_high_risk";
/// An issue's SLA was breached.
pub const ISSUE_SLA_BREACHED: &str = "issue.sla_breached";
/// A comment was added to an issue.
pub const COMMENT_CREATED: &str = "comment.created";
/// A comment on an issue was edited.
pub const COMMENT_UPDATED: &str = "comment.updated";
/// A comment on an issue was deleted.
pub const COMMENT_DELETED: &str = "comment.deleted";
/// A project update was posted.
pub const PROJECT_UPDATE_CREATED: &str = "project_update.created";

/// The other kinds of data Linear sends changes of: a delivery's `type` and
/// `action`, the event it is and what that means. A `ProjectUpdate` created
/// is [`PROJECT_UPDATE_CREATED`].
pub const ENTITIES: [(&str, &str, &str, &str); 35] = [
    (
        "Project",
        "create",
        "project.created",
        "A project was created",
    ),
    (
        "Project",
        "update",
        "project.updated",
        "A project was changed",
    ),
    (
        "Project",
        "remove",
        "project.deleted",
        "A project was deleted",
    ),
    (
        "ProjectUpdate",
        "update",
        "project_update.updated",
        "A project update was edited",
    ),
    (
        "ProjectUpdate",
        "remove",
        "project_update.deleted",
        "A project update was deleted",
    ),
    ("Cycle", "create", "cycle.created", "A cycle was created"),
    ("Cycle", "update", "cycle.updated", "A cycle was changed"),
    ("Cycle", "remove", "cycle.deleted", "A cycle was deleted"),
    (
        "Initiative",
        "create",
        "initiative.created",
        "An initiative was created",
    ),
    (
        "Initiative",
        "update",
        "initiative.updated",
        "An initiative was changed",
    ),
    (
        "Initiative",
        "remove",
        "initiative.deleted",
        "An initiative was deleted",
    ),
    (
        "InitiativeUpdate",
        "create",
        "initiative_update.created",
        "An initiative update was posted",
    ),
    (
        "InitiativeUpdate",
        "update",
        "initiative_update.updated",
        "An initiative update was edited",
    ),
    (
        "InitiativeUpdate",
        "remove",
        "initiative_update.deleted",
        "An initiative update was deleted",
    ),
    (
        "Document",
        "create",
        "document.created",
        "A document was created",
    ),
    (
        "Document",
        "update",
        "document.updated",
        "A document was changed",
    ),
    (
        "Document",
        "remove",
        "document.deleted",
        "A document was deleted",
    ),
    (
        "Attachment",
        "create",
        "attachment.created",
        "An attachment of an issue was added",
    ),
    (
        "Attachment",
        "update",
        "attachment.updated",
        "An attachment of an issue was changed",
    ),
    (
        "Attachment",
        "remove",
        "attachment.deleted",
        "An attachment of an issue was deleted",
    ),
    (
        "Reaction",
        "create",
        "reaction.created",
        "An emoji reaction was added",
    ),
    (
        "Reaction",
        "update",
        "reaction.updated",
        "An emoji reaction was changed",
    ),
    (
        "Reaction",
        "remove",
        "reaction.deleted",
        "An emoji reaction was removed",
    ),
    (
        "IssueLabel",
        "create",
        "label.created",
        "An issue label was created",
    ),
    (
        "IssueLabel",
        "update",
        "label.updated",
        "An issue label was changed",
    ),
    (
        "IssueLabel",
        "remove",
        "label.deleted",
        "An issue label was deleted",
    ),
    (
        "Customer",
        "create",
        "customer.created",
        "A customer was created",
    ),
    (
        "Customer",
        "update",
        "customer.updated",
        "A customer was changed",
    ),
    (
        "Customer",
        "remove",
        "customer.deleted",
        "A customer was deleted",
    ),
    (
        "CustomerNeed",
        "create",
        "customer_request.created",
        "A customer request was created",
    ),
    (
        "CustomerNeed",
        "update",
        "customer_request.updated",
        "A customer request was changed",
    ),
    (
        "CustomerNeed",
        "remove",
        "customer_request.deleted",
        "A customer request was deleted",
    ),
    (
        "User",
        "create",
        "user.created",
        "A user joined the workspace",
    ),
    ("User", "update", "user.updated", "A user was changed"),
    ("User", "remove", "user.deleted", "A user was removed"),
];

/// An event to write: its name and dedup key (none when empty).
type Chosen = (&'static str, String);

/// What the intake is.
#[must_use]
pub fn manifest() -> Manifest {
    let manifest = Manifest::new("linear", env!("CARGO_PKG_VERSION"))
        .description(
            "Issues, their SLAs and comments, projects and their updates, cycles, initiatives, \
             documents, attachments, reactions, labels, customers and users in Linear. Checks \
             Linear-Signature.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string("secret", "Signing secret of the Linear webhook")
                .from_provider()
                .required(),
        )
        .input(
            Input::array(
                "teams",
                "Team keys, such as ENG (empty is every team; only issues and comments are narrowed)",
                InputType::String,
            )
            .placeholder("ENG, OPS"),
        )
        .input(
            Input::array(
                "assignees",
                "Assignees: Linear user ids or emails; an issue event's issue must be assigned \
                 to one (empty is any issue; other events are not narrowed)",
                InputType::String,
            )
            .placeholder("agent@example.com"),
        )
        .input(
            Input::array(
                "labels",
                "Labels; an issue event's issue must have one, a labeled event must add one \
                 (empty is any issue; other events are not narrowed)",
                InputType::String,
            )
            .placeholder("agent, bug"),
        )
        .input(
            Input::array(
                "commentKeywords",
                "Comment keywords; a comment on an issue must contain one (empty is any comment)",
                InputType::String,
            )
            .placeholder("/agent"),
        )
        .input(
            Input::array(
                "ignore",
                "Ignore: Linear user ids or emails whose own changes and comments never fire, \
                 such as the agent's",
                InputType::String,
            )
            .placeholder("agent@example.com"),
        )
        .event(ISSUE_CREATED, "An issue was created")
        .event(
            ISSUE_UPDATED,
            "An issue was changed in any way; the payload's updatedFrom says what",
        )
        .event(ISSUE_ASSIGNED, "An issue was assigned to someone")
        .event(
            ISSUE_STATUS_CHANGED,
            "An issue moved to another status, such as In Progress or Done",
        )
        .event(ISSUE_LABELED, "An issue was given a label")
        .event(
            ISSUE_PRIORITY_CHANGED,
            "An issue was given another priority, such as Urgent",
        )
        .event(
            ISSUE_CYCLE_CHANGED,
            "An issue was added to a cycle, or moved to another",
        )
        .event(ISSUE_DELETED, "An issue was deleted")
        .event(ISSUE_SLA_SET, "An issue was given an SLA")
        .event(
            ISSUE_SLA_HIGH_RISK,
            "An issue's SLA is at high risk of being breached",
        )
        .event(ISSUE_SLA_BREACHED, "An issue's SLA was breached")
        .event(COMMENT_CREATED, "A comment was added to an issue")
        .event(COMMENT_UPDATED, "A comment on an issue was edited")
        .event(COMMENT_DELETED, "A comment on an issue was deleted")
        .event(
            PROJECT_UPDATE_CREATED,
            "A project update was posted, with the project's health",
        );
    ENTITIES
        .iter()
        .fold(manifest, |manifest, (_, _, name, description)| {
            manifest.event(*name, *description)
        })
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let request = &input.request;
    let secret = input.input_str("secret").unwrap_or_default();
    if let Err(reason) = auth::check(secret, request) {
        return Output::reject(reason);
    }
    let Ok(body) = serde_json::from_slice::<Value>(&request.body) else {
        return Output::reject("the body is not JSON");
    };
    let Ok(webhook) = Webhook::deserialize(&body) else {
        return Output::ignore("the body is not a Linear webhook event");
    };
    if let Err(reason) = auth::fresh(webhook.sent, &input.now) {
        return Output::reject(reason);
    }
    let ignore = input.input_strs("ignore");
    let actor = &webhook.actor;
    if [&actor.id, &actor.email]
        .into_iter()
        .any(|id| contains_fold(&ignore, id))
    {
        return Output::accept(Vec::new());
    }
    let field = |name: &str| body.get(name).unwrap_or(&Value::Null);
    let chosen = match (webhook.kind.as_str(), webhook.action.as_str()) {
        ("Issue", "create" | "update" | "remove") => {
            match data::<Issue>(&webhook, "data", field("data"), "issue") {
                Ok(issue) => issue_events(input, &webhook, &issue),
                Err(output) => return output,
            }
        }
        ("IssueSLA", action @ ("set" | "highRisk" | "breached")) => {
            match data::<Issue>(&webhook, "issueData", field("issueData"), "issue") {
                Ok(issue) => sla_event(input, &issue, action).into_iter().collect(),
                Err(output) => return output,
            }
        }
        ("Comment", "create" | "update" | "remove") => {
            match data(&webhook, "data", field("data"), "comment") {
                Ok(comment) => comment_event(input, &webhook, &comment)
                    .into_iter()
                    .collect(),
                Err(output) => return output,
            }
        }
        ("ProjectUpdate", "create") => {
            match data(&webhook, "data", field("data"), "project update") {
                Ok(update) => vec![project_update_event(&update)],
                Err(output) => return output,
            }
        }
        (kind, action) => {
            let Some((_, _, name, _)) = ENTITIES
                .iter()
                .find(|(entity, verb, _, _)| *entity == kind && *verb == action)
            else {
                return Output::accept(Vec::new());
            };
            match data(&webhook, "data", field("data"), "entity") {
                Ok(entity) => vec![entity_event(name, action, &entity)],
                Err(output) => return output,
            }
        }
    };
    Output::accept(write(&chosen, body))
}

/// The events `chosen`, each with the whole delivery `body` as its payload.
fn write(chosen: &[Chosen], body: Value) -> Vec<EventOut> {
    let Some((last, rest)) = chosen.split_last() else {
        return Vec::new();
    };
    let event =
        |(name, key): &Chosen, payload| EventOut::new(*name, payload).dedup_key(key.as_str());
    let mut events: Vec<EventOut> = rest.iter().map(|c| event(c, body.clone())).collect();
    events.push(event(last, body));
    events
}

/// The delivery's `field` (`data`, or an SLA event's `issueData`) as `T`,
/// a Linear `what`, or what to answer when it is not one.
fn data<T: DeserializeOwned>(
    webhook: &Webhook,
    field: &str,
    value: &Value,
    what: &str,
) -> Result<T, Output> {
    T::deserialize(value).map_err(|_| {
        Output::ignore(format!(
            "the {field} of the {} webhook is not a Linear {what}",
            webhook.kind
        ))
    })
}

/// Whether the registration watches `issue`'s team and assignee; its labels
/// are [`labeled`]'s.
fn watches(input: &HandleInput, issue: &Issue) -> bool {
    let teams = input.input_strs("teams");
    let assignees = input.input_strs("assignees");
    let assignee = &issue.assignee;
    (teams.is_empty() || contains_fold(&teams, &issue.team.key))
        && (assignees.is_empty()
            || [&assignee.id, &assignee.email]
                .into_iter()
                .any(|id| contains_fold(&assignees, id)))
}

/// Whether one of `set` is one of the registration's labels, or it names
/// none.
fn labeled(input: &HandleInput, set: &[&Label]) -> bool {
    let labels = input.input_strs("labels");
    labels.is_empty() || set.iter().any(|l| contains_fold(&labels, &l.name))
}

/// The events of an issue created, updated or deleted, for the issues the
/// registration watches.
fn issue_events(input: &HandleInput, webhook: &Webhook, issue: &Issue) -> Vec<Chosen> {
    let all: Vec<&Label> = issue.labels.iter().collect();
    if !watches(input, issue) {
        return Vec::new();
    }
    let has_label = labeled(input, &all);
    let mut events = Vec::new();
    match webhook.action.as_str() {
        "create" if has_label => events.push(issue_event(ISSUE_CREATED, issue)),
        "remove" if has_label => events.push(issue_event(ISSUE_DELETED, issue)),
        "update" => update_events(input, webhook, issue, has_label, &mut events),
        _ => {}
    }
    events
}

/// The events of what an update changed, onto `events`.
fn update_events(
    input: &HandleInput,
    webhook: &Webhook,
    issue: &Issue,
    has_label: bool,
    events: &mut Vec<Chosen>,
) {
    let changed = &webhook.updated_from;
    if has_label {
        events.push(issue_event(ISSUE_UPDATED, issue));
    }
    if has_label && changed.contains_key("assigneeId") && !issue.assignee.id.is_empty() {
        events.push(issue_event(ISSUE_ASSIGNED, issue));
    }
    if has_label && changed.contains_key("stateId") && !issue.state.name.is_empty() {
        events.push(issue_event(ISSUE_STATUS_CHANGED, issue));
    }
    if has_label && changed.contains_key("priority") {
        events.push(issue_event(ISSUE_PRIORITY_CHANGED, issue));
    }
    if has_label && changed.contains_key("cycleId") && !issue.cycle.label().is_empty() {
        events.push(issue_event(ISSUE_CYCLE_CHANGED, issue));
    }
    if let Some(before) = changed.get("labelIds") {
        let before: Vec<&str> = before
            .as_array()
            .map_or_default(|ids| ids.iter().filter_map(Value::as_str).collect());
        let added: Vec<&Label> = issue
            .labels
            .iter()
            .filter(|l| !before.contains(&l.id.as_str()))
            .collect();
        if !added.is_empty() && labeled(input, &added) {
            events.push(issue_event(ISSUE_LABELED, issue));
        }
    }
}

/// The event of an issue's SLA `action` (`set`, `highRisk` or `breached`), for an
/// issue the registration watches.
fn sla_event(input: &HandleInput, issue: &Issue, action: &str) -> Option<Chosen> {
    let all: Vec<&Label> = issue.labels.iter().collect();
    if !watches(input, issue) || !labeled(input, &all) {
        return None;
    }
    let name = match action {
        "breached" => ISSUE_SLA_BREACHED,
        "highRisk" => ISSUE_SLA_HIGH_RISK,
        _ => ISSUE_SLA_SET,
    };
    Some(issue_event(name, issue))
}

/// The event `name` of `issue`, with its dedup key.
fn issue_event(name: &'static str, issue: &Issue) -> Chosen {
    let key = match name {
        ISSUE_CREATED => format!("issue/{}/created", issue.id),
        ISSUE_DELETED => format!("issue/{}/deleted", issue.id),
        // One SLA can be set, at risk and breached once per deadline; without
        // one, no key rather than one every such event of the issue shares.
        ISSUE_SLA_SET | ISSUE_SLA_HIGH_RISK | ISSUE_SLA_BREACHED
            if issue.sla_breaches_at.is_empty() =>
        {
            String::new()
        }
        ISSUE_SLA_SET | ISSUE_SLA_HIGH_RISK | ISSUE_SLA_BREACHED => {
            format!("issue/{}/{name}/{}", issue.id, issue.sla_breaches_at)
        }
        _ => format!("issue/{}/{}/{name}", issue.id, issue.updated_at),
    };
    (name, key)
}

/// The event of a comment added to an issue, edited or deleted, unless the
/// registration does not watch its team or it has none of the keywords.
fn comment_event(input: &HandleInput, webhook: &Webhook, comment: &Comment) -> Option<Chosen> {
    let edited = webhook.action == "update";
    // A comment on a project update, an initiative update or a document; or
    // an update that left the text as it was, such as the thread resolved.
    if comment.issue_id.is_empty() || edited && !webhook.updated_from.contains_key("body") {
        return None;
    }
    let teams = input.input_strs("teams");
    if !teams.is_empty() && !contains_fold(&teams, &comment.issue.team.key) {
        return None;
    }
    let keywords = input.input_strs("commentKeywords");
    let body = comment.body.to_lowercase();
    if !keywords.is_empty()
        && !keywords
            .iter()
            .any(|k| !k.is_empty() && body.contains(&k.to_lowercase()))
    {
        return None;
    }
    let chosen = match webhook.action.as_str() {
        "create" => (COMMENT_CREATED, format!("comment/{}/created", comment.id)),
        "remove" => (COMMENT_DELETED, format!("comment/{}/deleted", comment.id)),
        _ => {
            let at = &comment.updated_at;
            // Without its time, no key rather than one every edit shares.
            let key = if at.is_empty() {
                String::new()
            } else {
                format!("comment/{}/{at}/edited", comment.id)
            };
            (COMMENT_UPDATED, key)
        }
    };
    Some(chosen)
}

/// The event of a project update posted.
///
/// Its project names no team, so every registration takes it.
fn project_update_event(update: &ProjectUpdate) -> Chosen {
    let key = format!("project_update/{}/created", update.id);
    (PROJECT_UPDATE_CREATED, key)
}

/// The event `name` of one of [`ENTITIES`], `action` its delivery's.
///
/// Linear sends a delivery again when it is not answered 200, so the key is
/// the entity, and the time of an update; none without them, rather than one
/// that others share.
fn entity_event(name: &'static str, action: &str, entity: &Entity) -> Chosen {
    let (id, at) = (&entity.id, &entity.updated_at);
    let key = match action {
        _ if id.is_empty() => String::new(),
        "update" if at.is_empty() => String::new(),
        "update" => format!("{name}/{id}/{at}"),
        _ => format!("{name}/{id}"),
    };
    (name, key)
}

/// Whether `list` has `value`, in any case; never for an empty value.
fn contains_fold(list: &[&str], value: &str) -> bool {
    !value.is_empty() && {
        let value = value.to_lowercase();
        list.iter().any(|item| item.to_lowercase() == value)
    }
}

#[cfg(test)]
mod tests;
