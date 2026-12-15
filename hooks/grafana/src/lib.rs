// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Grafana Alerting hook: for a webhook contact point of Grafana Alerting
//! (Grafana Cloud or self-hosted) with an HMAC signature. Grafana signs the
//! body with the shared secret using HMAC-SHA256 and sends the signature as
//! hex in a header ([`SIGNATURE_HEADER`] unless set otherwise); with a
//! timestamp header set, it puts a Unix timestamp there and signs
//! `timestamp:body`. The hook takes a request only when the signature
//! matches, and, with a timestamp header, only when the timestamp is within
//! [`TOLERANCE`] seconds of now.
//!
//! A notification carries a group of alerts. The hook writes one event per
//! alert that is firing or resolved, with a subject. Its payload is the
//! notification as Grafana sent it with `alerts` cut down to that one alert
//! (`[alert]`), every other field untouched, for the routes' tools and
//! workflows to read. Its dedup key is the alert's fingerprint, status and start, so a firing alert
//! that Grafana notifies again (each repeat interval) fires once. A
//! registration may watch only alerts whose labels match some `name=value`
//! pairs; anything else is accepted and writes nothing.
//!
//! Grafana's documentation:
//! - <https://grafana.com/docs/grafana/latest/alerting/configure-notifications/manage-contact-points/integrations/webhook-notifier/>:
//!   the webhook settings, the HMAC signature (secret, header, timestamp
//!   header; `HMAC(timestamp + ":" + body)`, hex), the default JSON payload
//!   and its example, and the alert object (`status`, `labels`,
//!   `annotations`, `startsAt`, `endsAt`, `values`, `generatorURL`,
//!   `fingerprint`, `silenceURL`, `dashboardURL`, `panelURL`, `imageURL`).

use mesher_hook_sdk::{EventOut, HandleInput, Input, InputType, Manifest, Output, svg_icon};
use serde_json::Value;

mod time;

/// The header Grafana puts the signature in unless set otherwise.
pub const SIGNATURE_HEADER: &str = "X-Grafana-Alerting-Signature";

/// The timestamp header the setup suggests; Grafana has no default.
pub const TIMESTAMP_HEADER: &str = "X-Grafana-Alerting-Timestamp";

/// How far a signed timestamp may be from now, in seconds. Grafana's docs say
/// only to check that it is recent.
pub const TOLERANCE: i64 = 5 * 60;

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    Manifest::new("grafana", env!("CARGO_PKG_VERSION"))
        .description(
            "Grafana Alerting: an alert firing or resolved. Checks the webhook's HMAC-SHA256 \
             signature.",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string(
                "secret",
                "Secret: the webhook's HMAC Signature secret in Grafana",
            )
            .secret()
            .required(),
        )
        .input(
            Input::string(
                "signatureHeader",
                "The HMAC Signature header (empty is X-Grafana-Alerting-Signature)",
            )
            .placeholder(SIGNATURE_HEADER),
        )
        .input(
            Input::string(
                "timestampHeader",
                "The HMAC Signature timestamp header, as set in Grafana (empty when none is set)",
            )
            .placeholder(TIMESTAMP_HEADER),
        )
        .input(
            Input::array(
                "labels",
                "Labels the alert must have, each name=value (empty is every alert)",
                InputType::String,
            )
            .placeholder("team=blue, severity=critical"),
        )
        .event("alert.firing", "An alert is firing")
        .event("alert.resolved", "An alert was resolved")
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    if let Err(reason) = authentic(input) {
        return Output::reject(reason);
    }
    let Ok(body) = serde_json::from_slice::<Value>(&input.request.body) else {
        return Output::reject("the body is not JSON: leave the webhook's Custom Payload empty");
    };
    let Value::Object(mut rest) = body else {
        return Output::accept(Vec::new());
    };
    let Some(Value::Array(alerts)) = rest.remove("alerts") else {
        return Output::accept(Vec::new());
    };
    let matchers = input.input_strs("labels");
    let events = alerts
        .into_iter()
        .filter_map(|alert| {
            let read = Alert::read(&alert);
            if !read.matches(&matchers) {
                return None;
            }
            let (name, subject) = read.event()?;
            // The notification with this one alert.
            let mut payload = rest.clone();
            payload.insert("alerts".to_owned(), Value::Array(vec![alert]));
            let mut event = EventOut::new(name, Value::Object(payload)).subject(&subject);
            if !read.fingerprint.is_empty() {
                event = event.dedup_key(format!(
                    "{}/{}/{}",
                    read.fingerprint, read.status, read.starts_at
                ));
            }
            Some(event)
        })
        .collect();
    Output::accept(events)
}

/// Whether the request is signed with the registration's secret, and, with
/// a timestamp header, recently.
fn authentic(input: &HandleInput) -> Result<(), String> {
    let header = configured(input, "signatureHeader").unwrap_or(SIGNATURE_HEADER);
    let Some(signature) = input.request.header(header) else {
        return Err(format!(
            "{header} is missing: set the webhook's HMAC Signature in Grafana"
        ));
    };
    let secret = input.input_str("secret").unwrap_or_default().as_bytes();
    let body = &input.request.body;
    let Some(stamp_header) = configured(input, "timestampHeader") else {
        return if mesher_hook_sdk::valid_hmac_sha256(secret, body, signature) {
            Ok(())
        } else {
            Err(format!("{header} does not match the secret"))
        };
    };
    let Some(stamp) = input.request.header(stamp_header) else {
        return Err(format!("{stamp_header} is missing"));
    };
    let mut message = Vec::with_capacity(stamp.len() + 1 + body.len());
    message.extend_from_slice(stamp.as_bytes());
    message.push(b':');
    message.extend_from_slice(body);
    if !mesher_hook_sdk::valid_hmac_sha256(secret, &message, signature) {
        return Err(format!("{header} does not match the secret"));
    }
    let Some(now) = time::rfc3339_seconds(&input.now) else {
        return Err(format!("no time to check {stamp_header} against"));
    };
    match time::digits(stamp) {
        Some(sent) if (now - sent).abs() <= TOLERANCE => Ok(()),
        _ => Err(format!(
            "{stamp_header} is not a Unix time within {TOLERANCE} seconds of now"
        )),
    }
}

/// The text input `name`, trimmed, when it is not empty.
fn configured<'a>(input: &'a HandleInput, name: &str) -> Option<&'a str> {
    input
        .input_str(name)
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

/// The string field `name` of `object`, trimmed; empty when it is missing or
/// not a string.
fn text(object: &Value, name: &str) -> String {
    object
        .get(name)
        .and_then(Value::as_str)
        .map_or_else(String::new, |value| value.trim().to_owned())
}

/// The string values of the object field `name`; none when it is missing or
/// not an object (Grafana's labels hold strings only).
fn strings(object: &Value, name: &str) -> Vec<(String, String)> {
    object
        .get(name)
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter_map(|(key, value)| Some((key.clone(), value.as_str()?.to_owned())))
        .collect()
}

/// One alert of a notification.
#[derive(Debug, Default)]
struct Alert {
    status: String,
    labels: Vec<(String, String)>,
    starts_at: String,
    fingerprint: String,
}

impl Alert {
    fn read(alert: &Value) -> Self {
        Self {
            status: text(alert, "status"),
            labels: strings(alert, "labels"),
            starts_at: text(alert, "startsAt"),
            fingerprint: text(alert, "fingerprint"),
        }
    }

    /// The value of the label `name`.
    fn label(&self, name: &str) -> Option<&str> {
        self.labels
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    /// Whether the alert has every `name=value` label of `matchers` (a bare
    /// `name`: has the label); no matchers take every alert.
    fn matches(&self, matchers: &[&str]) -> bool {
        matchers.iter().all(|matcher| {
            let (name, value) = matcher
                .split_once('=')
                .map_or((matcher.trim(), None), |(name, value)| {
                    (name.trim(), Some(value.trim()))
                });
            name.is_empty()
                || self
                    .label(name)
                    .is_some_and(|have| value.is_none_or(|want| have == want))
        })
    }

    /// The name and subject of the alert's event, when it is firing or
    /// resolved.
    fn event(&self) -> Option<(&'static str, String)> {
        let (name, verb) = match self.status.as_str() {
            "firing" => ("alert.firing", "is firing"),
            "resolved" => ("alert.resolved", "was resolved"),
            _ => return None,
        };
        let subject = match self.label("alertname") {
            None | Some("") => format!("Grafana alert {verb}"),
            Some(rule) => format!("Grafana: {rule} {verb}"),
        };
        Some((name, subject))
    }
}

#[cfg(test)]
mod tests;
