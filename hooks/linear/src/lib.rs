// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Linear hook: for a Linear webhook. It takes a request whose
//! `Linear-Signature` is the hex HMAC-SHA256 of the body under the webhook's
//! signing secret and whose `webhookTimestamp` is within a minute of now, and
//! writes an event for an issue created, assigned, moved to another status,
//! given another priority, added to a cycle, given a label or deleted; an
//! issue's SLA at high risk or breached; a comment on an issue added or
//! edited; and a project update posted. Each event's payload is the
//! delivery exactly as Linear sent it, for the routes' tools and workflows
//! to read; the hook only names the event and gives it a subject and a dedup
//! key. One update can change several of these at once and then writes one
//! event for each, each with the whole delivery. A registration may take
//! only some teams, assignees and labels, only comments with a keyword, and
//! may ignore the changes of some users (such as the agent's own); anything
//! else (other changes, comment removals, projects, cycles, any other
//! entity) is accepted and writes nothing.
//!
//! Set up a webhook (Settings → API → New webhook, or the `webhookCreate`
//! mutation) with the hook's URL, the data change events `Issues`,
//! `Issue comments` and `Project updates` and the `Issue SLA` events, and
//! paste the webhook's signing secret, shown on its detail page.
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
//!   actor types they hold, and `ProjectUpdateHealthType`), and the event
//!   types its webhook client names (`IssueSLA`, `ProjectUpdate`):
//!   <https://github.com/linear/linear/blob/master/packages/sdk/src/webhooks/types.ts>

use mesher_hook_sdk::{EventOut, HandleInput, Input, InputType, Manifest, Output, svg_icon};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

use payload::{Comment, Issue, Label, ProjectUpdate, Webhook};

mod auth;
mod payload;

/// An issue was created.
pub const ISSUE_CREATED: &str = "issue.created";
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
/// An issue's SLA is at high risk of being breached.
pub const ISSUE_SLA_HIGH_RISK: &str = "issue.sla_high_risk";
/// An issue's SLA was breached.
pub const ISSUE_SLA_BREACHED: &str = "issue.sla_breached";
/// A comment was added to an issue.
pub const COMMENT_CREATED: &str = "comment.created";
/// A comment on an issue was edited.
pub const COMMENT_UPDATED: &str = "comment.updated";
/// A project update was posted.
pub const PROJECT_UPDATE_CREATED: &str = "project_update.created";

/// An event to write: its name, subject and dedup key (none when empty).
type Chosen = (&'static str, String, String);

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    Manifest::new("linear", env!("CARGO_PKG_VERSION"))
        .description(
            "Issues created, assigned, moved, reprioritized, added to a cycle, labeled and \
             deleted, SLAs at risk or breached, comments on issues and project updates. Checks \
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
                "Team keys, such as ENG (empty is every team; project updates are not narrowed)",
                InputType::String,
            )
            .placeholder("ENG, OPS"),
        )
        .input(
            Input::array(
                "assignees",
                "Assignees: Linear user ids or emails; an issue event's issue must be assigned \
                 to one (empty is any issue; comments and project updates are not narrowed)",
                InputType::String,
            )
            .placeholder("agent@example.com"),
        )
        .input(
            Input::array(
                "labels",
                "Labels; an issue event's issue must have one, a labeled event must add one \
                 (empty is any issue; comments and project updates are not narrowed)",
                InputType::String,
            )
            .placeholder("agent, bug"),
        )
        .input(
            Input::array(
                "commentKeywords",
                "Comment keywords; a comment added or edited must contain one (empty is any \
                 comment)",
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
        .event(
            ISSUE_SLA_HIGH_RISK,
            "An issue's SLA is at high risk of being breached",
        )
        .event(ISSUE_SLA_BREACHED, "An issue's SLA was breached")
        .event(COMMENT_CREATED, "A comment was added to an issue")
        .event(COMMENT_UPDATED, "A comment on an issue was edited")
        .event(
            PROJECT_UPDATE_CREATED,
            "A project update was posted, with the project's health",
        )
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
        ("IssueSLA", action @ ("highRisk" | "breached")) => {
            match data::<Issue>(&webhook, "issueData", field("issueData"), "issue") {
                Ok(issue) => sla_event(input, &issue, action).into_iter().collect(),
                Err(output) => return output,
            }
        }
        ("Comment", "create" | "update") => {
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
        // A comment removed, an SLA set, or another entity: projects,
        // cycles, labels, reactions.
        _ => Vec::new(),
    };
    Output::accept(write(&chosen, body))
}

/// The events `chosen`, each with the whole delivery `body` as its payload.
fn write(chosen: &[Chosen], body: Value) -> Vec<EventOut> {
    let Some((last, rest)) = chosen.split_last() else {
        return Vec::new();
    };
    let event = |(name, subject, key): &Chosen, payload| {
        EventOut::new(*name, payload)
            .subject(subject)
            .dedup_key(key.as_str())
    };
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
        "create" if has_label => events.push(issue_event(ISSUE_CREATED, "created", issue)),
        "remove" if has_label => events.push(issue_event(ISSUE_DELETED, "deleted", issue)),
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
    let assignee = &issue.assignee;
    if has_label && changed.contains_key("assigneeId") && !assignee.id.is_empty() {
        let verb = words(&["assigned to", assignee.name()]);
        events.push(issue_event(ISSUE_ASSIGNED, &verb, issue));
    }
    if has_label && changed.contains_key("stateId") && !issue.state.name.is_empty() {
        let verb = format!("moved to {}", issue.state.name);
        events.push(issue_event(ISSUE_STATUS_CHANGED, &verb, issue));
    }
    if has_label && changed.contains_key("priority") {
        let verb = match issue.priority_label.as_str() {
            "" => "given another priority".to_owned(),
            label => format!("set to priority {label}"),
        };
        events.push(issue_event(ISSUE_PRIORITY_CHANGED, &verb, issue));
    }
    let cycle = issue.cycle.label();
    if has_label && changed.contains_key("cycleId") && !cycle.is_empty() {
        let verb = format!("added to {cycle}");
        events.push(issue_event(ISSUE_CYCLE_CHANGED, &verb, issue));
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
            let verb = format!("labeled {}", names(&added));
            events.push(issue_event(ISSUE_LABELED, &verb, issue));
        }
    }
}

/// The event of an issue's SLA `action` (`highRisk` or `breached`), for an
/// issue the registration watches.
fn sla_event(input: &HandleInput, issue: &Issue, action: &str) -> Option<Chosen> {
    let all: Vec<&Label> = issue.labels.iter().collect();
    if !watches(input, issue) || !labeled(input, &all) {
        return None;
    }
    let (name, verb) = if action == "breached" {
        (ISSUE_SLA_BREACHED, "SLA breached")
    } else {
        (ISSUE_SLA_HIGH_RISK, "SLA at high risk")
    };
    Some(issue_event(name, verb, issue))
}

/// The event `name` of an issue that was `verb` (`created`, `moved to Done`).
fn issue_event(name: &'static str, verb: &str, issue: &Issue) -> Chosen {
    let key = match name {
        ISSUE_CREATED => format!("issue/{}/created", issue.id),
        ISSUE_DELETED => format!("issue/{}/deleted", issue.id),
        // One SLA can be at risk and breached once per deadline; without
        // one, no key rather than one every such event of the issue shares.
        ISSUE_SLA_HIGH_RISK | ISSUE_SLA_BREACHED if issue.sla_breaches_at.is_empty() => {
            String::new()
        }
        ISSUE_SLA_HIGH_RISK | ISSUE_SLA_BREACHED => {
            format!("issue/{}/{name}/{}", issue.id, issue.sla_breaches_at)
        }
        _ => format!("issue/{}/{}/{name}", issue.id, issue.updated_at),
    };
    let subject = titled(&words(&["Linear", &issue.identifier, verb]), &issue.title);
    (name, subject, key)
}

/// The event of a comment added to an issue or edited, unless the
/// registration does not watch its team or it has none of the keywords.
fn comment_event(input: &HandleInput, webhook: &Webhook, comment: &Comment) -> Option<Chosen> {
    let created = webhook.action == "create";
    // A comment on a project update, an initiative update or a document; or
    // an update that left the text as it was, such as the thread resolved.
    if comment.issue_id.is_empty() || !created && !webhook.updated_from.contains_key("body") {
        return None;
    }
    let issue = &comment.issue;
    let teams = input.input_strs("teams");
    if !teams.is_empty() && !contains_fold(&teams, &issue.team.key) {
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
    let on = if issue.identifier.is_empty() {
        "an issue"
    } else {
        &issue.identifier
    };
    let (name, edited, key) = if created {
        (
            COMMENT_CREATED,
            "",
            format!("comment/{}/created", comment.id),
        )
    } else {
        let at = &comment.updated_at;
        // Without its time, no key rather than one every edit shares.
        let key = if at.is_empty() {
            String::new()
        } else {
            format!("comment/{}/{at}/edited", comment.id)
        };
        (COMMENT_UPDATED, "edited", key)
    };
    let subject = titled(&words(&["Linear comment on", on, edited]), &issue.title);
    Some((name, subject, key))
}

/// The event of a project update posted. Its project names no team, so
/// every registration takes it.
fn project_update_event(update: &ProjectUpdate) -> Chosen {
    let health = match update.health.as_str() {
        "onTrack" => "On track",
        "atRisk" => "At risk",
        "offTrack" => "Off track",
        other => other,
    };
    let head = words(&["Linear project update on", &update.project.name]);
    let subject = if health.is_empty() {
        head
    } else {
        format!("{head}: {health}")
    };
    let key = format!("project_update/{}/created", update.id);
    (PROJECT_UPDATE_CREATED, subject, key)
}

/// Whether `list` has `value`, in any case; never for an empty value.
fn contains_fold(list: &[&str], value: &str) -> bool {
    !value.is_empty() && {
        let value = value.to_lowercase();
        list.iter().any(|item| item.to_lowercase() == value)
    }
}

/// The labels' names, separated by commas.
fn names(labels: &[&Label]) -> String {
    labels
        .iter()
        .map(|l| l.name.as_str())
        .filter(|name| !name.is_empty())
        .collect::<Vec<_>>()
        .join(", ")
}

/// The words that are not empty, separated by spaces.
fn words(words: &[&str]) -> String {
    words
        .iter()
        .filter(|word| !word.is_empty())
        .copied()
        .collect::<Vec<_>>()
        .join(" ")
}

/// `head`, then `: ` and `title` when there is one.
fn titled(head: &str, title: &str) -> String {
    if title.is_empty() {
        head.to_owned()
    } else {
        format!("{head}: {title}")
    }
}

#[cfg(test)]
mod tests;
