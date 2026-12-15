// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

use mesher_hook_sdk::Request;
use serde_json::json;

use super::*;

const SECRET: &str = "s3cret";

/// The example payloads of Cloudflare's webhook payload schema reference,
/// cut from the page as they are: the envelope every notification follows,
/// and three of its examples by alert type.
const SCHEMA: &str = include_str!("../testdata/schema.json");
const HEALTH_CHECK: &str = include_str!("../testdata/health_check.json");
const DDOS_L7: &str = include_str!("../testdata/ddos_l7.json");
const WORKERS_OBSERVABILITY: &str = include_str!("../testdata/workers_observability.json");

/// The body a destination's **Save and Test** sends, from Cloudflare's
/// "Configure webhooks" page.
const TEST_MESSAGE: &str = include_str!("../testdata/test_message.json");

const NO_SECRET: &str = "cf-webhook-auth does not match the secret";

/// A request with `headers` to a registration whose secret is `secret`.
fn delivery(headers: &[(&str, &str)], body: impl AsRef<[u8]>, secret: &str) -> HandleInput {
    HandleInput {
        abi_version: 1,
        registration_id: "r1".into(),
        request: Request {
            method: "POST".into(),
            path: "/".into(),
            headers: headers
                .iter()
                .map(|(name, value)| (name.to_ascii_lowercase(), vec![(*value).to_owned()]))
                .collect(),
            body: body.as_ref().to_vec(),
            ..Request::default()
        },
        inputs: [("secret".to_owned(), json!(secret))].into_iter().collect(),
        now: String::new(),
    }
}

fn send(body: impl AsRef<[u8]>) -> Output {
    handle(&delivery(&[(SECRET_HEADER, SECRET)], body, SECRET))
}

/// The single event of an accepted request, which the manifest must declare.
fn one(output: Output) -> EventOut {
    assert!(output.accept, "{output:?}");
    let [event] = <[EventOut; 1]>::try_from(output.events).unwrap();
    assert!(
        manifest().events.iter().any(|e| e.name == event.name),
        "{} is not in the manifest",
        event.name
    );
    event
}

fn none(output: &Output) {
    assert!(output.accept && output.events.is_empty(), "{output:?}");
    assert_eq!(output.reason, "");
}

fn rejected(output: &Output, reason: &str) {
    assert!(!output.accept);
    assert_eq!(output.reason, reason);
    assert_eq!(output.events, []);
}

/// `body` as JSON with `changes` over it (a `null` removes the field).
fn changed(body: &str, changes: &Value) -> String {
    let mut value: Value = serde_json::from_str(body).unwrap();
    for (key, change) in changes.as_object().unwrap() {
        if change.is_null() {
            value.as_object_mut().unwrap().remove(key);
        } else {
            value[key] = change.clone();
        }
    }
    value.to_string()
}

#[test]
fn declares_its_inputs_and_events() {
    let manifest = manifest();
    assert_eq!(manifest.name, "cloudflare");
    assert_eq!(manifest.version, "2.0.0");
    assert!(manifest.icon.starts_with("data:image/svg+xml;base64,"));
    let inputs: Vec<_> = manifest
        .inputs
        .iter()
        .map(|i| (i.name.as_str(), i.secret, i.required))
        .collect();
    assert_eq!(inputs, [("secret", true, true)]);
    let events: Vec<_> = manifest.events.iter().map(|e| e.name.as_str()).collect();
    let listed: Vec<_> = EVENTS.iter().map(|(_, name, ..)| *name).collect();
    assert_eq!(events, listed);
}

#[test]
fn hook_json_describes_this_hook() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}

#[test]
fn the_icon_is_safe() {
    let svg = include_str!("../icon.svg");
    assert!(svg.starts_with("<svg xmlns=\"http://www.w3.org/2000/svg\""));
    for bad in ["<script", " href", "url(", " on", "<style"] {
        assert!(!svg.contains(bad), "{bad}");
    }
}

#[test]
fn refuses_a_request_without_the_secret() {
    for headers in [
        &[][..],
        &[(SECRET_HEADER, "wrong")],
        &[(SECRET_HEADER, "s3cret ")],
        &[("cf-webhook-auth-x", SECRET)],
    ] {
        rejected(&handle(&delivery(headers, HEALTH_CHECK, SECRET)), NO_SECRET);
    }
}

#[test]
fn an_empty_secret_never_matches() {
    rejected(
        &handle(&delivery(&[(SECRET_HEADER, "")], HEALTH_CHECK, "")),
        NO_SECRET,
    );
    rejected(&handle(&delivery(&[], HEALTH_CHECK, "")), NO_SECRET);
}

#[test]
fn refuses_a_body_that_is_not_json() {
    rejected(&send("not json"), "the body is not JSON");
}

#[test]
fn the_test_message_writes_nothing() {
    none(&send(TEST_MESSAGE));
}

#[test]
fn alert_types_it_does_not_read_write_nothing() {
    none(&send(DDOS_L7));
    none(&send(WORKERS_OBSERVABILITY));
    none(&send(SCHEMA));
    none(&send("[]"));
    none(&send(changed(HEALTH_CHECK, &json!({"alert_type": 7}))));
}

// The payload is the notification exactly as Cloudflare sent it.
#[test]
fn a_health_check_status_change() {
    let event = one(send(HEALTH_CHECK));
    assert_eq!(
        event,
        EventOut {
            name: "health_check.changed".into(),
            dedup_key: format!(
                "health_check_status_notification/000eaa907ed24e78946d3a93adb2ae57/ALERT_STATE_EVENT_START/1136214245/{}",
                digest("The description of my Cloudflare notification.")
            ),
            subject: "Cloudflare health check: The description of my Cloudflare notification."
                .into(),
            payload: serde_json::from_str(HEALTH_CHECK).unwrap(),
            faq: Vec::new(),
        }
    );
}

#[test]
fn each_alert_type_it_reads_writes_its_event() {
    for (kind, name, label, _) in EVENTS {
        let body = changed(
            SCHEMA,
            &json!({"alert_type": kind, "alert_event": END, "text": "Down."}),
        );
        let event = one(send(&body));
        assert_eq!(
            event,
            EventOut {
                name: name.into(),
                dedup_key: format!("{kind}/string/{END}/1136214245/{}", digest("Down.")),
                subject: format!("Cloudflare {label} ended: Down."),
                payload: serde_json::from_str(&body).unwrap(),
                faq: Vec::new(),
            }
        );
    }
}

#[test]
fn a_bare_notification_has_a_bare_subject() {
    let body = json!({"alert_type": "tunnel_health_event", "name": "Tunnels", "ts": "soon"});
    let event = one(send(body.to_string()));
    assert_eq!(event.subject, "Cloudflare tunnel health");
    assert_eq!(event.dedup_key, "");
    assert_eq!(event.payload, body);
    let ended = json!({"alert_type": "incident_alert", "alert_event": END});
    let event = one(send(ended.to_string()));
    assert_eq!(event.subject, "Cloudflare incident ended");
}

#[test]
fn an_other_alert_event_is_not_an_end() {
    let body = changed(
        HEALTH_CHECK,
        &json!({"alert_event": "ALERT_STATE_EVENT_OTHER"}),
    );
    let event = one(send(body));
    assert!(!event.subject.contains("ended"));
    assert!(event.dedup_key.contains("/ALERT_STATE_EVENT_OTHER/"));
}

#[test]
fn a_long_text_makes_a_cut_subject() {
    let text =
        "An incident affecting Cloudflare Pages builds in all regions was resolved after an hour";
    let body = changed(
        HEALTH_CHECK,
        &json!({"alert_type": "incident_alert", "text": text}),
    );
    let event = one(send(body));
    assert_eq!(
        event.subject,
        mesher_hook_sdk::subject(&format!("Cloudflare incident: {text}"))
    );
    assert!(event.subject.ends_with('…'));
}

/// Two notifications of one alert in the same second are two events; the
/// same notification sent twice is one; without `ts`, no key.
#[test]
fn the_key_tells_notifications_of_one_alert_apart() {
    let key = |text: &str| {
        one(send(changed(
            SCHEMA,
            &json!({"alert_type": "pages_event_alert", "text": text}),
        )))
        .dedup_key
    };
    assert_ne!(key("Deployment started"), key("Deployment failed"));
    assert_eq!(key("Deployment failed"), key("Deployment failed"));
    assert_eq!(digest("Down.").len(), 16);
    let no_ts = changed(
        SCHEMA,
        &json!({"alert_type": "pages_event_alert", "ts": null}),
    );
    assert_eq!(one(send(no_ts)).dedup_key, "");
}
