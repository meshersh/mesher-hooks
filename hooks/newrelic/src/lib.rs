// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The New Relic hook: for a webhook destination of New Relic alerts that a
//! workflow notifies. New Relic does not sign its webhooks; the destination
//! can send `Bearer Token` authorization, `Authorization: Bearer <token>`, so
//! the destination is set up with the registration's token there, and the
//! hook takes a request only when the header holds it. The workflow's
//! payload is a Handlebars template of New Relic's variables: it is given
//! [`TEMPLATE`], and the hook reads only what that template writes.
//!
//! It writes one event for an issue that is activated, acknowledged or
//! closed. The event's payload is the body the template rendered, as New
//! Relic sent it, for the routes' tools and workflows to read; the hook only
//! names the event and gives it a subject. The template's `current_state` is worked out as the docs' own
//! xMatters template does it: closed when the issue has a close time, else
//! acknowledged when it has an acknowledge time, else open. The dedup key,
//! the issue id and that state, keeps the other updates a workflow sends
//! (priority changed, alert events added) from firing again. A registration
//! may watch some priorities or policies only; anything else is accepted and
//! writes nothing.
//!
//! New Relic's documentation:
//! - <https://docs.newrelic.com/docs/alerts/get-notified/notification-integrations/#webhook>:
//!   the webhook destination (endpoint URL; `Basic Authentication` or `Bearer
//!   Token`; custom headers), the payload as a Handlebars template, and the
//!   xMatters webhook template.
//! - <https://docs.newrelic.com/docs/alerts/get-notified/custom-variables-alert-event-workflows/>:
//!   the variables (`issueId`, `state`, `triggerEvent`, `issueTitle`,
//!   `priority`, `accumulations.policyName`, `accumulations.conditionName`,
//!   `entitiesData.names`, `accumulations.runbookUrl`, `issuePageUrl`,
//!   `acknowledgedBy`, `issueAcknowledgedAt`, `closedBy`, `issueClosedAt`,
//!   `issueUpdatedAt`, `workflowName`) and their values.
//! - <https://docs.newrelic.com/docs/alerts/get-notified/message-templates/>:
//!   the `json` helper and `#if` for attributes that may be missing.
//! - <https://docs.newrelic.com/docs/alerts/get-notified/alert-event-workflows/>:
//!   the notification triggers (activated, acknowledged, closed, priority
//!   changed, other updates).

use mesher_hook_sdk::{EventOut, HandleInput, Input, InputType, Manifest, Output, equal, svg_icon};
use serde_json::Value;

/// The payload to give the workflow's webhook, as is.
pub const TEMPLATE: &str = r#"{
  "issue_id": {{json issueId}},
  "current_state": {{#if issueClosedAt}}"closed"{{else if issueAcknowledgedAt}}"acknowledged"{{else}}"open"{{/if}},
  "state": {{json state}},
  "trigger_event": {{#if triggerEvent}}{{json triggerEvent}}{{else}}""{{/if}},
  "title": {{json issueTitle}},
  "priority": {{json priority}},
  "policies": {{#if accumulations.policyName}}{{json accumulations.policyName}}{{else}}[]{{/if}},
  "conditions": {{#if accumulations.conditionName}}{{json accumulations.conditionName}}{{else}}[]{{/if}},
  "entities": {{#if entitiesData}}{{#if entitiesData.names}}{{json entitiesData.names}}{{else}}[]{{/if}}{{else}}[]{{/if}},
  "runbooks": {{#if accumulations.runbookUrl}}{{json accumulations.runbookUrl}}{{else}}[]{{/if}},
  "issue_url": {{json issuePageUrl}},
  "acknowledged_by": {{#if acknowledgedBy}}{{json acknowledgedBy}}{{else}}""{{/if}},
  "acknowledged_at": {{#if issueAcknowledgedAt}}{{json issueAcknowledgedAt}}{{else}}""{{/if}},
  "closed_by": {{#if closedBy}}{{json closedBy}}{{else}}""{{/if}},
  "closed_at": {{#if issueClosedAt}}{{json issueClosedAt}}{{else}}""{{/if}},
  "updated_at": {{json issueUpdatedAt}},
  "workflow": {{#if workflowName}}{{json workflowName}}{{else}}""{{/if}}
}"#;

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    Manifest::new("newrelic", env!("CARGO_PKG_VERSION"))
        .description(
            "New Relic alert issues: activated, acknowledged, closed. Checks the Authorization \
             bearer token.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string(
                "token",
                "Token: the webhook destination's Bearer Token authorization",
            )
            .secret()
            .required(),
        )
        .input(
            Input::array(
                "priorities",
                "Issue priorities (empty is every issue)",
                InputType::String,
            )
            .placeholder("CRITICAL, HIGH"),
        )
        .input(
            Input::array(
                "policies",
                "Alert policy names, one of which the issue must have (empty is every issue)",
                InputType::String,
            )
            .placeholder("Production services"),
        )
        .event("issue.activated", "An issue was activated")
        .event("issue.acknowledged", "An issue was acknowledged")
        .event("issue.closed", "An issue was closed")
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let token = input.input_str("token").unwrap_or_default();
    let sent = input
        .request
        .header("Authorization")
        .and_then(|value| value.strip_prefix("Bearer "))
        .unwrap_or_default();
    if token.is_empty() || !equal(token.as_bytes(), sent.as_bytes()) {
        return Output::reject("Authorization is not \"Bearer <token>\" with the token");
    }
    let Ok(body) = serde_json::from_slice::<Value>(&input.request.body) else {
        return Output::reject("the body is not JSON: give the workflow the hook's payload");
    };
    let issue = Issue::read(&body);
    let Some((name, verb)) = issue.event_name() else {
        return Output::accept(Vec::new());
    };
    if !any(
        &input.input_strs("priorities"),
        std::slice::from_ref(&issue.priority),
        true,
    ) || !any(&input.input_strs("policies"), &issue.policies, false)
    {
        return Output::accept(Vec::new());
    }
    let subject = if issue.title.is_empty() {
        format!("New Relic issue {verb}")
    } else {
        format!("New Relic: {} {verb}", issue.title)
    };
    let mut event = EventOut::new(name, body).subject(&subject);
    if !issue.id.is_empty() {
        event = event.dedup_key(format!("{}/{}", issue.id, issue.current_state));
    }
    Output::accept(vec![event])
}

/// Whether one of `have` is in `list` (in any case when `fold`); an empty
/// list takes everything.
fn any(list: &[&str], have: &[String], fold: bool) -> bool {
    list.is_empty()
        || have.iter().any(|value| {
            list.iter().any(|want| {
                let want = want.trim();
                if fold {
                    want.eq_ignore_ascii_case(value)
                } else {
                    want == value
                }
            })
        })
}

/// The field `name` of `body` as text: a string trimmed, a number written
/// out; anything else is empty.
fn text(body: &Value, name: &str) -> String {
    match body.get(name) {
        Some(Value::String(text)) => text.trim().to_owned(),
        Some(Value::Number(number)) => number.to_string(),
        _ => String::new(),
    }
}

/// The non-empty strings of the array field `name` of `body`.
fn list(body: &Value, name: &str) -> Vec<String> {
    body.get(name)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_owned)
        .collect()
}

/// What [`TEMPLATE`] writes.
#[derive(Debug, Default)]
struct Issue {
    id: String,
    current_state: String,
    state: String,
    title: String,
    priority: String,
    policies: Vec<String>,
}

impl Issue {
    fn read(body: &Value) -> Self {
        Self {
            id: text(body, "issue_id"),
            current_state: text(body, "current_state"),
            state: text(body, "state"),
            title: text(body, "title"),
            priority: text(body, "priority"),
            policies: list(body, "policies"),
        }
    }

    /// The event and its verb, if the issue is in a state of interest: an
    /// open issue only once it is activated (not while it is `CREATED`).
    fn event_name(&self) -> Option<(&'static str, &'static str)> {
        match self.current_state.as_str() {
            "open" if !self.state.eq_ignore_ascii_case("CREATED") => {
                Some(("issue.activated", "was activated"))
            }
            "acknowledged" => Some(("issue.acknowledged", "was acknowledged")),
            "closed" => Some(("issue.closed", "was closed")),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests;
