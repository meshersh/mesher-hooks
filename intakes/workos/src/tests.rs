// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

use mesher_intake_sdk::{Request, hmac_sha256_hex};
use serde_json::json;

use super::*;

/// The recorded requests: their headers, signed apart from the intake (see
/// `tests/fixtures/README.md`).
const REQUESTS: &str = include_str!("../tests/fixtures/requests.json");

/// Each recorded body, by its file's name.
const BODIES: [(&str, &str); 5] = [
    (
        "user.created.json",
        include_str!("../tests/fixtures/user.created.json"),
    ),
    (
        "authentication.failed.json",
        include_str!("../tests/fixtures/authentication.failed.json"),
    ),
    (
        "dsync.user.created.json",
        include_str!("../tests/fixtures/dsync.user.created.json"),
    ),
    (
        "connection.saml_certificate_renewal_required.json",
        include_str!("../tests/fixtures/connection.saml_certificate_renewal_required.json"),
    ),
    (
        "organization_role.changed.json",
        include_str!("../tests/fixtures/organization_role.changed.json"),
    ),
];

/// When the requests were signed.
const NOW: &str = "2026-01-01T00:00:00Z";

/// A request with `headers` and `body` to a registration with `inputs`, at
/// `now`.
fn request(headers: &[(&str, &str)], body: &str, inputs: &Value, now: &str) -> HandleInput {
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
            body: body.as_bytes().to_vec(),
            ..Request::default()
        },
        inputs: inputs.as_object().cloned().unwrap(),
        now: now.into(),
    }
}

/// Each recorded request, with the event it must write.
fn recorded() -> Vec<(String, HandleInput)> {
    let recorded: Value = serde_json::from_str(REQUESTS).unwrap();
    recorded["requests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|sent| {
            let (_, body) = BODIES
                .iter()
                .find(|(file, _)| sent["file"] == *file)
                .unwrap();
            let headers: Vec<_> = sent["headers"]
                .as_object()
                .unwrap()
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str().unwrap()))
                .collect();
            (
                sent["event"].as_str().unwrap().to_owned(),
                request(&headers, body, &recorded["inputs"], NOW),
            )
        })
        .collect()
}

/// The recorded request that writes `event`.
fn recorded_as(event: &str) -> HandleInput {
    let (_, input) = recorded()
        .into_iter()
        .find(|(name, _)| name == event)
        .unwrap();
    input
}

/// The single event of an accepted request, which the manifest must declare.
fn one(output: Output) -> EventOut {
    assert!(output.accept, "{output:?}");
    assert_eq!(output.reason, "");
    let [event] = <[EventOut; 1]>::try_from(output.events).unwrap();
    assert!(
        manifest().events.iter().any(|e| e.name == event.name),
        "{}",
        event.name
    );
    event
}

fn ignored(output: &Output, reason: &str) {
    assert!(output.accept, "{output:?}");
    assert_eq!(output.reason, reason);
    assert_eq!(output.events, []);
}

fn rejected(output: &Output, reason: &str) {
    assert!(!output.accept, "{output:?}");
    assert_eq!(output.reason, reason);
    assert_eq!(output.events, []);
}

#[test]
fn hook_json_describes_this_intake() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}

#[test]
fn the_manifest_declares_its_inputs_and_only_events_a_host_takes() {
    let manifest = manifest();
    assert_eq!(manifest.name, "workos");
    let inputs: Vec<_> = manifest
        .inputs
        .iter()
        .map(|i| (i.name.as_str(), i.secret, i.required))
        .collect();
    assert_eq!(inputs, [("secret", true, true),]);
    assert!(manifest.events.len() <= 64, "{}", manifest.events.len());
    for event in &manifest.events {
        assert!(hook_file::is_event_name(&event.name), "{}", event.name);
        assert!(!event.description.is_empty(), "{}", event.name);
        let same = manifest
            .events
            .iter()
            .filter(|e| e.name == event.name)
            .count();
        assert_eq!(same, 1, "{}", event.name);
    }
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
fn every_recorded_request_writes_its_event_with_the_body_as_sent() {
    let recorded = recorded();
    assert_eq!(recorded.len(), BODIES.len());
    for (name, input) in recorded {
        let event = one(handle(&input));
        let body: Value = serde_json::from_slice(&input.request.body).unwrap();
        assert_eq!((event.name, event.payload), (name, body));
    }
}

const SECRET: &str = "example-workos-secret";

/// `body` signed with the test secret at `NOW`.
fn send(body: &str) -> Output {
    let signature = hmac_sha256_hex(
        SECRET.as_bytes(),
        format!("1767225600000.{body}").as_bytes(),
    );
    let header = format!("t=1767225600000, v1={signature}");
    with_header(&header, body, NOW)
}

/// `body` with `header` as its `WorkOS-Signature`, at `now`.
fn with_header(header: &str, body: &str, now: &str) -> Output {
    let inputs = json!({"secret": SECRET});
    handle(&request(
        &[("WorkOS-Signature", header)],
        body,
        &inputs,
        now,
    ))
}

#[test]
fn every_type_is_written_as_an_event_the_manifest_declares() {
    for (kind, name) in TYPES {
        let body = json!({"object": "event", "id": "event_1", "event": kind, "data": {}});
        let event = one(send(&body.to_string()));
        assert_eq!((event.name.as_str(), event.payload), (name, body), "{kind}");
        assert_eq!(event.dedup_key, "event_1");
        let same = TYPES.iter().filter(|(other, _)| *other == kind).count();
        assert_eq!(same, 1, "{kind}");
    }
}

#[test]
fn every_event_is_written_for_some_type() {
    for (name, _) in EVENTS {
        assert!(TYPES.iter().any(|(_, event)| *event == name), "{name}");
    }
}

#[test]
fn a_family_shares_an_event_whose_payload_names_the_type() {
    let event = one(handle(&recorded_as("authentication.failed")));
    assert_eq!(event.payload["event"], "authentication.password_failed");
}

#[test]
fn an_event_without_an_id_has_no_dedup_key() {
    let event = one(send(r#"{"event": "user.created"}"#));
    assert_eq!(event.dedup_key, "");
}

#[test]
fn other_or_missing_types_write_nothing() {
    for body in [
        r#"{"event": "user.renamed"}"#,
        r#"{"event": 1}"#,
        "{}",
        "[]",
    ] {
        ignored(
            &send(body),
            "the body's event is not a WorkOS event the intake writes",
        );
    }
}

#[test]
fn refuses_a_signed_body_that_is_not_json() {
    rejected(&send("nope"), "the body is not JSON");
}

#[test]
fn refuses_what_is_not_signed_right_or_is_old() {
    let body = r#"{"event": "user.created"}"#;
    let hash = hmac_sha256_hex(
        SECRET.as_bytes(),
        format!("1767225600000.{body}").as_bytes(),
    );
    let good = format!("t=1767225600000, v1={hash}");
    let no_match = "WorkOS-Signature has no v1 signature of its timestamp and the body under the signing secret";
    for (header, now, reason) in [
        ("v1=00", NOW, "WorkOS-Signature has no t= timestamp"),
        (
            "t=soon, v1=00",
            NOW,
            "the WorkOS-Signature timestamp is not a Unix time in milliseconds",
        ),
        (
            "t=1767225600000",
            NOW,
            "WorkOS-Signature has no v1 signature",
        ),
        ("t=1767225600000, v1=00", NOW, no_match),
        (&format!("t=1767225600001, v1={hash}"), NOW, no_match),
        (
            &good,
            "",
            "the host gave no time to check the WorkOS-Signature timestamp",
        ),
        (
            &good,
            "2026-01-01T00:05:01Z",
            "the WorkOS-Signature timestamp is more than 5 minutes from now",
        ),
        (
            &good,
            "2025-12-31T23:54:59Z",
            "the WorkOS-Signature timestamp is more than 5 minutes from now",
        ),
    ] {
        rejected(&with_header(header, body, now), reason);
    }
    for now in ["2026-01-01T00:05:00Z", "2025-12-31T23:55:00Z"] {
        assert!(with_header(&good, body, now).accept, "{now}");
    }
    rejected(&with_header(&good, "{}", NOW), no_match);
    rejected(
        &handle(&request(&[], body, &json!({"secret": SECRET}), NOW)),
        "WorkOS-Signature is missing",
    );
    rejected(
        &handle(&request(
            &[("WorkOS-Signature", &good)],
            body,
            &json!({}),
            NOW,
        )),
        "no signing secret is set",
    );
}

#[test]
fn takes_the_header_with_or_without_a_space_after_its_comma() {
    let body = r#"{"event": "user.created"}"#;
    let hash = hmac_sha256_hex(
        SECRET.as_bytes(),
        format!("1767225600000.{body}").as_bytes(),
    );
    for header in [
        format!("t=1767225600000,v1={hash}"),
        format!("v1={hash}, t=1767225600000, x"),
    ] {
        one(with_header(&header, body, NOW));
    }
}
