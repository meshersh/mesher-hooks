// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The fixtures are Rootly's own examples from
//! <https://docs.rootly.com/configuration/event-payloads.md>: the
//! `incident.*` payload, the `alert.updated` manual reassignment payload and
//! the `pulse.*` payload, copied as they are but for one trailing comma after
//! `issued_at` in the incident and pulse examples, which made them not JSON.

use mesher_hook_sdk::{MAX_SUBJECT_LENGTH, Request, hmac_sha256_hex};
use serde_json::{Map, json};

use super::*;

const SECRET: &str = "s3cret";

/// The time of the docs' example header, and a host time 1 s later.
const TIMESTAMP: &str = "1492774588";
const NOW: &str = "2017-04-21T11:36:29Z";

const INCIDENT: &str = include_str!("../fixtures/incident.created.json");
const ALERT: &str = include_str!("../fixtures/alert.updated.json");
const PULSE: &str = include_str!("../fixtures/pulse.created.json");

/// The `event.id` of [`INCIDENT`] and of [`ALERT`].
const INCIDENT_EVENT_ID: &str = "9839c4ca-5e7b-416d-ad95-d09ae0c8eead";
const ALERT_EVENT_ID: &str = "39ad7696-7e4c-4114-88c9-258c4211d630";

const NOT_SIGNED: &str =
    "X-Rootly-Signature has no v1 signature of its timestamp and the body under the secret";
const NOT_JSON: &str = "the body is not JSON";
const NOT_AN_EVENT: &str = "the body is not a Rootly webhook event";

/// `body` signed with [`SECRET`] at [`TIMESTAMP`] as Rootly signs it.
fn signature(body: &[u8]) -> String {
    let message = [TIMESTAMP.as_bytes(), body].concat();
    format!(
        "t={TIMESTAMP},v1={}",
        hmac_sha256_hex(SECRET.as_bytes(), &message)
    )
}

/// A delivery of `body`, signed, at [`NOW`], to a registration that takes
/// alerts of `urgencies` (none: every one).
fn delivery(body: impl AsRef<[u8]>, urgencies: &[&str]) -> HandleInput {
    let body = body.as_ref();
    let mut inputs = Map::new();
    inputs.insert("secret".into(), json!(SECRET));
    if !urgencies.is_empty() {
        inputs.insert("urgencies".into(), json!(urgencies));
    }
    let headers = [
        ("content-type", "application/json".to_owned()),
        ("x-rootly-signature", signature(body)),
    ];
    HandleInput {
        abi_version: 1,
        registration_id: "r1".into(),
        request: Request {
            method: "POST".into(),
            path: "/".into(),
            headers: headers
                .into_iter()
                .map(|(name, value)| (name.to_owned(), vec![value]))
                .collect(),
            body: body.to_vec(),
            ..Request::default()
        },
        inputs,
        now: NOW.into(),
    }
}

fn with_signature(mut input: HandleInput, signature: &str) -> HandleInput {
    input
        .request
        .headers
        .insert("x-rootly-signature".into(), vec![signature.into()]);
    input
}

/// `fixture` with `event.type` set to `kind` and `change` made to it.
fn webhook(fixture: &str, kind: &str, change: impl FnOnce(&mut Value)) -> String {
    let mut body: Value = serde_json::from_str(fixture).unwrap();
    body["event"]["type"] = json!(kind);
    change(&mut body);
    body.to_string()
}

fn alert_created() -> String {
    webhook(ALERT, "alert.created", |_| {})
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

#[test]
fn declares_its_inputs_and_events() {
    let mut manifest = serde_json::to_value(manifest()).unwrap();
    let icon = manifest["icon"].take();
    assert_eq!(
        icon,
        json!(svg_icon(include_str!("../icon.svg"))),
        "the icon is icon.svg"
    );
    assert_eq!(
        manifest,
        json!({
            "abiVersion": 1, "name": "rootly", "version": "2.0.0", "icon": null,
            "description": "Incidents created, updated, mitigated, resolved and cancelled, and alerts created. Checks X-Rootly-Signature.",
            "inputs": [
                {"name": "secret", "label": "Signing secret of the Rootly webhook endpoint", "type": "string", "secret": true, "fromProvider": true, "required": true},
                {"name": "urgencies", "label": "Alert urgencies (empty is every alert; incidents are not narrowed)", "placeholder": "high", "type": "array", "items": "string"},
            ],
            "events": [
                {"name": "incident.created", "description": "An incident was opened"},
                {"name": "incident.updated", "description": "A field of an incident changed"},
                {"name": "incident.mitigated", "description": "An incident was marked as mitigated"},
                {"name": "incident.resolved", "description": "An incident was resolved"},
                {"name": "incident.cancelled", "description": "An incident was cancelled"},
                {"name": "alert.created", "description": "An alert was created"},
            ],
        })
    );
}

#[test]
fn the_icon_is_a_plain_svg() {
    let svg = include_str!("../icon.svg");
    assert!(svg.starts_with("<svg xmlns=\"http://www.w3.org/2000/svg\""));
    // No script, event handler, link or external reference.
    for unsafe_part in ["<script", " on", "href", "url(", "http:", "https:"] {
        assert!(
            !svg.replace("http://www.w3.org/2000/svg", "")
                .contains(unsafe_part),
            "{unsafe_part}"
        );
    }
}

// The docs give no signature to test against; this one is from
// `printf 1492774588 | cat - incident.created.json | openssl dgst -sha256 -hmac s3cret`.
#[test]
fn signs_the_timestamp_then_the_body() {
    let header = "t=1492774588,v1=8c477a5363254d89a3e61bda4d36bd32ca5b2597e94f58cb582a11bdcd4d0088";
    assert_eq!(signature(INCIDENT.as_bytes()), header);
    one(handle(&with_signature(delivery(INCIDENT, &[]), header)));
}

#[test]
fn one_v1_signature_must_match() {
    let body = INCIDENT.as_bytes();
    let right = signature(body);
    let right = right.strip_prefix(&format!("t={TIMESTAMP},v1=")).unwrap();
    let wrong = hmac_sha256_hex(b"old secret", body);
    for header in [
        format!("t={TIMESTAMP},v1={right}"),
        format!("v1={right},t={TIMESTAMP}"),
        format!("t={TIMESTAMP}, v1={right}"),
        format!("t={TIMESTAMP},v1={wrong},v1={right}"),
        format!("t={TIMESTAMP},v1={}", right.to_ascii_uppercase()),
        // The first timestamp is the one signed.
        format!("t={TIMESTAMP},t=1,v1={right}"),
    ] {
        one(handle(&with_signature(delivery(INCIDENT, &[]), &header)));
    }
    for header in [
        format!("t={TIMESTAMP}"),
        format!("t={TIMESTAMP},v1={wrong}"),
        format!("t={TIMESTAMP},v0={right}"),
        format!("t={TIMESTAMP},v1= {right}"),
        format!("t=1492774589,v1={right}"),
        format!("t={TIMESTAMP},v1={}", &right[1..]),
    ] {
        rejected(
            &handle(&with_signature(delivery(INCIDENT, &[]), &header)),
            NOT_SIGNED,
        );
    }
}

#[test]
fn the_signature_header_is_checked() {
    let mut input = delivery(INCIDENT, &[]);
    input.request.headers.clear();
    rejected(&handle(&input), "X-Rootly-Signature is missing");
    for header in ["", "v1=00", "t,v1=00", "T=1492774588"] {
        rejected(
            &handle(&with_signature(delivery(INCIDENT, &[]), header)),
            "X-Rootly-Signature has no t= timestamp",
        );
    }
    for header in ["t=,v1=00", "t=-1,v1=00", "t=1.5,v1=00", "t= 1,v1=00"] {
        rejected(
            &handle(&with_signature(delivery(INCIDENT, &[]), header)),
            "the X-Rootly-Signature timestamp is not a Unix time",
        );
    }
}

#[test]
fn the_secret_is_needed() {
    for secret in [json!(""), json!(null)] {
        let mut input = delivery(INCIDENT, &[]);
        input.inputs.insert("secret".into(), secret);
        rejected(&handle(&input), "no secret is set");
    }
    let mut input = delivery(INCIDENT, &[]);
    input.inputs.insert("secret".into(), json!("another"));
    rejected(&handle(&input), NOT_SIGNED);
}

#[test]
fn the_timestamp_is_within_five_minutes() {
    for now in [
        "2017-04-21T11:36:28Z",
        "2017-04-21T11:41:28Z",
        "2017-04-21T11:31:28Z",
        "2017-04-21T04:41:28-07:00",
    ] {
        let mut input = delivery(INCIDENT, &[]);
        input.now = now.into();
        one(handle(&input));
    }
    for now in ["2017-04-21T11:41:29Z", "2017-04-21T11:31:27Z"] {
        let mut input = delivery(INCIDENT, &[]);
        input.now = now.into();
        rejected(
            &handle(&input),
            "the X-Rootly-Signature timestamp is more than 5 minutes from now",
        );
    }
    for now in ["", "yesterday"] {
        let mut input = delivery(INCIDENT, &[]);
        input.now = now.into();
        rejected(
            &handle(&input),
            "the host gave no time to check the X-Rootly-Signature timestamp",
        );
    }
}

#[test]
fn a_body_that_is_no_event_writes_nothing() {
    for body in ["1", r#"{"event": "x"}"#, r#"{"data": {"id": 1}}"#] {
        let output = handle(&delivery(body, &[]));
        assert!(output.accept && output.events.is_empty(), "{body}");
        assert_eq!(output.reason, NOT_AN_EVENT, "{body}");
    }
    for body in ["", "{", "not json"] {
        rejected(&handle(&delivery(body, &[])), NOT_JSON);
    }
    // serde takes `[]` as a struct with every field defaulted.
    for body in ["{}", "[]", r#"{"event": null, "data": null}"#] {
        none(&handle(&delivery(body, &[])));
    }
}

#[test]
fn other_event_types_write_nothing() {
    none(&handle(&delivery(PULSE, &[])));
    // The docs' alert example is an update, which the hook does not write.
    none(&handle(&delivery(ALERT, &[])));
    for kind in [
        "incident.in_triage",
        "incident.deleted",
        "incident.scheduled.created",
        "incident_post_mortem.created",
        "incident",
        "alert.resolved",
        "genius_workflow_run.failed",
    ] {
        none(&handle(&delivery(webhook(INCIDENT, kind, |_| {}), &[])));
    }
}

// The payload is the delivery exactly as Rootly sent it.
#[test]
fn an_incident_created() {
    let event = one(handle(&delivery(INCIDENT, &[])));
    assert_eq!(
        event,
        EventOut {
            name: "incident.created".into(),
            dedup_key: INCIDENT_EVENT_ID.into(),
            subject: "Rootly #19 created: Sparkling Frost".into(),
            payload: serde_json::from_str(INCIDENT).unwrap(),
            faq: Vec::new(),
        }
    );
}

#[test]
fn every_incident_event_is_named_by_its_verb() {
    for verb in INCIDENT_VERBS {
        let kind = format!("incident.{verb}");
        let event = one(handle(&delivery(webhook(INCIDENT, &kind, |_| {}), &[])));
        assert_eq!(event.name, kind);
        assert_eq!(event.subject, format!("Rootly #19 {verb}: Sparkling Frost"));
    }
}

#[test]
fn an_incident_with_little_data() {
    let body = json!({
        "event": {"type": "incident.mitigated"},
        "data": {"id": "b7eed587", "title": null},
    });
    let event = one(handle(&delivery(body.to_string(), &[])));
    assert_eq!(
        event,
        EventOut {
            name: "incident.mitigated".into(),
            dedup_key: String::new(),
            subject: "Rootly b7eed587 mitigated".into(),
            payload: body,
            faq: Vec::new(),
        }
    );
}

#[test]
fn a_long_title_makes_a_short_subject() {
    let title = "word ".repeat(40);
    let body = webhook(INCIDENT, "incident.updated", |body| {
        body["data"]["title"] = json!(title);
    });
    let event = one(handle(&delivery(body, &[])));
    assert!(event.subject.chars().count() <= MAX_SUBJECT_LENGTH);
    assert!(event.subject.starts_with("Rootly #19 updated: word"));
}

#[test]
fn an_alert_created() {
    let body = alert_created();
    let event = one(handle(&delivery(&body, &[])));
    assert_eq!(
        event,
        EventOut {
            name: "alert.created".into(),
            dedup_key: ALERT_EVENT_ID.into(),
            subject: "Rootly alert: API latency is above threshold".into(),
            payload: serde_json::from_str(&body).unwrap(),
            faq: Vec::new(),
        }
    );
}

#[test]
fn an_alert_with_little_data() {
    let body = json!({"event": {"type": "alert.created"}, "data": {"alert_urgency": null}});
    let event = one(handle(&delivery(body.to_string(), &[])));
    assert_eq!(event.subject, "Rootly alert");
    assert_eq!(event.payload, body);
}

#[test]
fn only_watched_urgencies() {
    for urgencies in [&["high"][..], &["low", "HIGH"]] {
        one(handle(&delivery(alert_created(), urgencies)));
    }
    for urgencies in [&["low"][..], &["High "]] {
        none(&handle(&delivery(alert_created(), urgencies)));
    }
    // Incidents are not narrowed by urgency.
    one(handle(&delivery(INCIDENT, &["low"])));
}

#[test]
fn hook_json_describes_this_hook() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}
