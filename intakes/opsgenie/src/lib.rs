// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Opsgenie intake: for Opsgenie's outgoing Webhook integration, which
//! posts an alert's actions (created, acknowledged, closed, escalated, ...)
//! to a URL as JSON. Opsgenie does not sign these requests; the integration
//! lets a user add custom headers. So the integration is set up with the
//! registration's token in the custom header [`TOKEN_HEADER`], and the intake
//! takes a request only when that header holds the token.
//!
//! It writes one event for an alert created, acknowledged, closed or
//! escalated. The event's payload is the alert action exactly as Opsgenie
//! sent it, for the routes' tools and workflows to read; the intake only names
//! the event. Any other action (a note, a tag, a
//! custom action, ...) is accepted and writes nothing. A registration may
//! watch alerts with some tags only.
//!
//! Opsgenie sends no delivery id: the dedup key is the alert id, the action
//! and the alert's `updatedAt` (an escalation: its escalation, the notified
//! recipient, its repeat count and time), so the same action posted twice
//! fires once.
//!
//! Opsgenie's documentation (Opsgenie is shut down on December 15, 2027;
//! <https://www.atlassian.com/software/opsgenie/migration>):
//! - <https://support.atlassian.com/opsgenie/docs/integrate-opsgenie-with-webhook/>:
//!   the integration, its alert actions and custom headers.
//! - <https://support.atlassian.com/opsgenie/docs/opsgenie-edge-connector-alert-action-data/>:
//!   the JSON body of every action, with examples (this crate's fixtures).

use mesher_intake_sdk::{
    EventOut, HandleInput, Input, InputType, Manifest, Output, equal, svg_icon,
};
use serde::Deserialize;
use serde_json::Value;

/// The custom header that carries the registration's token.
pub const TOKEN_HEADER: &str = "X-Hook-Token";

/// What the intake is.
#[must_use]
pub fn manifest() -> Manifest {
    Manifest::new("opsgenie", env!("CARGO_PKG_VERSION"))
        .description(
            "Alerts: created, acknowledged, closed, escalated. Checks the X-Hook-Token custom \
             header.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string(
                "token",
                "Token: the integration's custom header X-Hook-Token, with the token as its value",
            )
            .secret()
            .required(),
        )
        .input(
            Input::array(
                "tags",
                "Alert tags, one of which the alert must have (empty is every alert; an \
                 escalation names no tags and always passes)",
                InputType::String,
            )
            .placeholder("critical, payments"),
        )
        .event("alert.created", "An alert was created")
        .event("alert.acknowledged", "An alert was acknowledged")
        .event("alert.closed", "An alert was closed")
        .event("alert.escalated", "An alert was escalated")
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let token = input.input_str("token").unwrap_or_default();
    let sent = input.request.header(TOKEN_HEADER).unwrap_or_default();
    if token.is_empty() || !equal(token.as_bytes(), sent.as_bytes()) {
        return Output::reject("X-Hook-Token does not match the token");
    }
    let Ok(body) = serde_json::from_slice::<Value>(&input.request.body) else {
        return Output::reject("the body is not JSON");
    };
    let Ok(action) = Body::deserialize(&body) else {
        return Output::ignore("the body is not an Opsgenie alert action");
    };
    let (name, key) = match action.action.as_str() {
        "Create" => ("alert.created", action.key()),
        "Acknowledge" => ("alert.acknowledged", action.key()),
        "Close" => ("alert.closed", action.key()),
        "Escalate" => ("alert.escalated", action.escalation_key()),
        _ => return Output::accept(Vec::new()),
    };
    // An escalation names no tags.
    if name != "alert.escalated" && !tagged(&input.input_strs("tags"), &action.alert.tags) {
        return Output::accept(Vec::new());
    }
    Output::accept(vec![EventOut::new(name, body).dedup_key(key)])
}

/// Whether one of `tags` is in `list`; an empty list takes every alert.
fn tagged(list: &[&str], tags: &[String]) -> bool {
    list.is_empty()
        || tags
            .iter()
            .any(|tag| list.iter().any(|want| want.trim() == tag.trim()))
}

/// The body of an alert action, as far as the intake reads it. Every field is
/// optional: the docs' examples leave some out for some actions.
#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Body {
    action: String,
    alert: Alert,
    escalation_id: String,
    escalation_name: String,
    escalation_notify: Notify,
    escalation_time: Value,
    repeat_count: Value,
}

/// The alert's fields the intake decodes.
#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Alert {
    #[serde(rename = "alertId")]
    id: String,
    tiny_id: String,
    message: String,
    tags: Vec<String>,
    updated_at: Value,
}

/// Who an escalation notified.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Notify {
    id: String,
}

/// A number or a string as text; anything else is empty.
fn text(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Number(number) => number.to_string(),
        _ => String::new(),
    }
}

impl Body {
    /// The dedup key of an alert created, acknowledged or closed.
    fn key(&self) -> String {
        let alert = &self.alert;
        let mut key = [alert.id.as_str(), &self.action].join("/");
        let updated = text(&alert.updated_at);
        if !updated.is_empty() {
            key.extend(["/", &updated]);
        }
        key
    }

    /// The dedup key of an escalation.
    fn escalation_key(&self) -> String {
        [
            self.alert.id.as_str(),
            &self.action,
            &self.escalation_id,
            &self.escalation_notify.id,
            &text(&self.repeat_count),
            &text(&self.escalation_time),
        ]
        .join("/")
    }
}

#[cfg(test)]
mod tests;
