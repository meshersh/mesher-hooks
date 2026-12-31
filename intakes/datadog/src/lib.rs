// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Datadog intake: for a webhook of Datadog's Webhooks integration that a
//! monitor notifies (`@webhook-<name>` in its message). Datadog does not sign
//! its webhooks; it sends the custom headers and the payload a user writes,
//! with `$VARIABLES` filled in. So the webhook is set up with the token of
//! the registration in a custom header, [`TOKEN_HEADER`], and with the
//! payload [`TEMPLATE`]: the intake takes a request only when that header
//! holds the token, and reads only what the template writes.
//!
//! It writes one event for a monitor that triggered, went to warning,
//! recovered or has no data. The event's payload is the body the template
//! rendered, as Datadog sent it, for the routes' tools and workflows to read;
//! the intake only names the event. The event's `$ID` keeps a delivery Datadog sends twice from firing twice.
//! A registration may watch some monitor priorities or tags only; anything
//! else (a renotification, say) is accepted and writes nothing.
//!
//! Datadog's documentation:
//! - <https://docs.datadoghq.com/integrations/webhooks/>: setup, custom
//!   headers, custom variables, authentication, the `$VARIABLES` and the
//!   event types.
//! - <https://docs.datadoghq.com/api/latest/webhooks-integration/>: a
//!   webhook's `custom_headers` (a JSON object of headers), `payload` and
//!   `encode_as` (`json` by default).

use mesher_intake_sdk::{
    EventOut, HandleInput, Input, InputType, Manifest, Output, equal, svg_icon,
};
use serde_json::Value;

/// The custom header that carries the registration's token.
pub const TOKEN_HEADER: &str = "X-Hook-Token";

/// The payload to give the webhook, as is. Every value is a string, as
/// Datadog's examples write them.
pub const TEMPLATE: &str = r#"{
  "id": "$ID",
  "alert_id": "$ALERT_ID",
  "transition": "$ALERT_TRANSITION",
  "priority": "$ALERT_PRIORITY",
  "title": "$ALERT_TITLE",
  "status": "$ALERT_STATUS",
  "scope": "$ALERT_SCOPE",
  "query": "$ALERT_QUERY",
  "event_type": "$EVENT_TYPE",
  "hostname": "$HOSTNAME",
  "tags": "$TAGS",
  "link": "$LINK"
}"#;

/// What the intake is.
#[must_use]
pub fn manifest() -> Manifest {
    Manifest::new("datadog", env!("CARGO_PKG_VERSION"))
        .description(
            "Monitor alerts: triggered, warning, recovered, no data. Checks the X-Hook-Token \
             custom header.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string(
                "token",
                "Token: the webhook's custom headers are {\"X-Hook-Token\": \"<token>\"}",
            )
            .secret()
            .required(),
        )
        .input(
            Input::array(
                "priorities",
                "Monitor priorities (empty is every monitor)",
                InputType::String,
            )
            .placeholder("P1, P2"),
        )
        .input(
            Input::array(
                "tags",
                "Tags, one of which the event must have (empty is every event)",
                InputType::String,
            )
            .placeholder("env:prod, team:payments"),
        )
        .event("monitor.triggered", "A monitor triggered")
        .event("monitor.warning", "A monitor went to warning")
        .event("monitor.recovered", "A monitor recovered")
        .event("monitor.no_data", "A monitor has no data")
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
        return Output::reject("the body is not JSON: give the webhook the intake's payload");
    };
    let notification = Notification::read(&body);
    let Some(name) = transition(&notification.transition) else {
        // A renotification, or what the template does not write.
        return Output::accept(Vec::new());
    };
    if !watched(&input.input_strs("priorities"), &notification.priority)
        || !tagged(&input.input_strs("tags"), &notification.tags)
    {
        return Output::accept(Vec::new());
    }
    Output::accept(vec![EventOut::new(name, body).dedup_key(notification.id)])
}

/// The event for a `$ALERT_TRANSITION`, if it is one of interest. The docs give these values as examples: `Recovered`,
/// `Triggered`/`Re-Triggered`, `No Data`/`Re-No Data`, `Warn`/`Re-Warn`,
/// `Renotify`.
fn transition(transition: &str) -> Option<&'static str> {
    match transition.strip_prefix("Re-").unwrap_or(transition) {
        "Triggered" => Some("monitor.triggered"),
        "Warn" => Some("monitor.warning"),
        "Recovered" => Some("monitor.recovered"),
        "No Data" => Some("monitor.no_data"),
        _ => None,
    }
}

/// Whether `priority` is in `list`; an empty list watches every monitor.
fn watched(list: &[&str], priority: &str) -> bool {
    list.is_empty() || list.iter().any(|p| p.trim().eq_ignore_ascii_case(priority))
}

/// Whether one of the comma-separated `tags` is in `list`; an empty list
/// takes every event.
fn tagged(list: &[&str], tags: &str) -> bool {
    list.is_empty()
        || tags
            .split(',')
            .map(str::trim)
            .any(|tag| list.iter().any(|want| want.trim() == tag))
}

/// What [`TEMPLATE`] writes. A field missing, or neither a string nor a
/// number, is empty.
#[derive(Debug, Default)]
struct Notification {
    id: String,
    transition: String,
    priority: String,
    tags: String,
}

impl Notification {
    fn read(body: &Value) -> Self {
        let field = |name: &str| match body.get(name) {
            Some(Value::String(text)) => text.trim().to_owned(),
            Some(Value::Number(number)) => number.to_string(),
            _ => String::new(),
        };
        Self {
            id: field("id"),
            transition: field("transition"),
            priority: field("priority"),
            tags: field("tags"),
        }
    }
}

#[cfg(test)]
mod tests;
