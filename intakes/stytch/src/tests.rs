// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

use base64::{Engine as _, engine::general_purpose::STANDARD};
use hmac::{Hmac, KeyInit, Mac};
use mesher_intake_sdk::Request;
use serde_json::json;
use sha2::Sha256;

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
        "user.new_device.json",
        include_str!("../tests/fixtures/user.new_device.json"),
    ),
    (
        "member.updated.json",
        include_str!("../tests/fixtures/member.updated.json"),
    ),
    (
        "member.impersonated.json",
        include_str!("../tests/fixtures/member.impersonated.json"),
    ),
    (
        "scim_group.member_added.json",
        include_str!("../tests/fixtures/scim_group.member_added.json"),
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
    assert_eq!(manifest.name, "stytch");
    let inputs: Vec<_> = manifest
        .inputs
        .iter()
        .map(|i| (i.name.as_str(), i.secret, i.required))
        .collect();
    assert_eq!(inputs, [("secret", true, true), ("sources", false, false),]);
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

const BODY: &str = r#"{"object_type": "user", "action": "CREATE", "source": "DIRECT"}"#;
const UNKNOWN: &str = "the body's object_type and action are not a Stytch event the intake writes";

const TIMESTAMP: &str = "1767225600";
const SECRET: &str = "whsec_ZXhhbXBsZSBrZXksIG5vdCBhIHNlY3JldA==";

/// The `svix-signature` of `body` under the test secret.
fn signature(id: &str, body: &str) -> String {
    let key = STANDARD
        .decode(SECRET.strip_prefix("whsec_").unwrap())
        .unwrap();
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&key).unwrap();
    mac.update(format!("{id}.{TIMESTAMP}.{body}").as_bytes());
    format!("v1,{}", STANDARD.encode(mac.finalize().into_bytes()))
}

/// `body` signed at `NOW`, as the message `msg_1`, to a registration with
/// `inputs` besides its secret.
fn send_with(body: &str, mut inputs: Value) -> Output {
    inputs["secret"] = json!(SECRET);
    let signed = signature("msg_1", body);
    let headers = [
        ("svix-id", "msg_1"),
        ("svix-timestamp", TIMESTAMP),
        ("svix-signature", signed.as_str()),
    ];
    handle(&request(&headers, body, &inputs, NOW))
}

fn send(body: &str) -> Output {
    send_with(body, json!({}))
}

#[test]
fn every_object_and_action_is_written_from_every_source() {
    for (kind, name, _) in EVENTS {
        let (object, action) = kind.split_once('.').unwrap();
        for source in ["DIRECT", "DASHBOARD", "SCIM"] {
            let body =
                json!({"object_type": object, "action": action.to_uppercase(), "source": source});
            let event = one(send(&body.to_string()));
            assert_eq!((event.name.as_str(), event.payload), (name, body), "{kind}");
        }
    }
}

#[test]
fn a_registration_may_take_some_sources_only() {
    for sources in [json!([]), json!(["DIRECT"]), json!(["SCIM", " direct "])] {
        one(send_with(BODY, json!({"sources": sources})));
    }
    for sources in [json!(["SCIM"]), json!(["DIRECTORY", "DASHBOARD"])] {
        ignored(
            &send_with(BODY, json!({"sources": sources})),
            "the event's source is not one of the registration's",
        );
    }
}

#[test]
fn the_payload_tells_the_source_of_an_event() {
    let event = one(handle(&recorded_as("member.updated")));
    assert_eq!(event.payload["source"], "SCIM");
}

#[test]
fn other_or_missing_objects_and_actions_write_nothing() {
    for body in [
        r#"{"object_type": "user", "action": "RENAME"}"#,
        r#"{"object_type": "session", "action": "CREATE"}"#,
        r#"{"object_type": "user"}"#,
        r#"{"object_type": 1, "action": 1}"#,
        "[]",
    ] {
        ignored(&send(body), UNKNOWN);
    }
}

#[test]
fn refuses_a_signed_body_that_is_not_json() {
    rejected(&send("nope"), "the body is not JSON");
}

#[test]
fn an_attempt_sent_again_keeps_its_dedup_key() {
    let (_, input) = recorded().remove(0);
    let event = one(handle(&input));
    assert_eq!(event.dedup_key, "msg_example1");
    assert_eq!(one(handle(&input)), event);
}

#[test]
fn takes_the_standard_webhooks_header_names_too() {
    let signed = signature("msg_1", BODY);
    let headers = [
        ("webhook-id", "msg_1"),
        ("webhook-timestamp", TIMESTAMP),
        ("webhook-signature", signed.as_str()),
    ];
    let event = one(handle(&request(
        &headers,
        BODY,
        &json!({"secret": SECRET}),
        NOW,
    )));
    assert_eq!(event.dedup_key, "msg_1");
}

#[test]
fn takes_any_of_the_signatures_while_a_secret_rotates() {
    let both = format!("v1,b2xk {}", signature("msg_1", BODY));
    let headers = [
        ("svix-id", "msg_1"),
        ("svix-timestamp", TIMESTAMP),
        ("svix-signature", both.as_str()),
    ];
    one(handle(&request(
        &headers,
        BODY,
        &json!({"secret": SECRET}),
        NOW,
    )));
}

#[test]
fn takes_svixs_own_example() {
    // <https://docs.svix.com/receiving/verifying-payloads/how-manual>
    let headers = [
        ("svix-id", "msg_p5jXN8AQM9LWM0D4loKWxJek"),
        ("svix-timestamp", "1614265330"),
        (
            "svix-signature",
            "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=",
        ),
    ];
    let inputs = json!({"secret": "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"});
    let output = handle(&request(
        &headers,
        r#"{"test": 2432232314}"#,
        &inputs,
        "2021-02-25T15:02:10Z",
    ));
    ignored(&output, UNKNOWN);
}

#[test]
fn refuses_what_is_not_signed_right_or_is_old() {
    let signed = signature("msg_1", BODY);
    let all = [
        ("svix-id", "msg_1"),
        ("svix-timestamp", TIMESTAMP),
        ("svix-signature", signed.as_str()),
    ];
    let with = |headers: &[(&str, &str)], secret: &str, now: &str| {
        handle(&request(headers, BODY, &json!({"secret": secret}), now))
    };
    let no_match = "svix-signature does not match the signing secret";
    let old = "svix-timestamp is more than 5 minutes from now";
    for (output, reason) in [
        (with(&all, "", NOW), "the signing secret is empty"),
        (
            with(&all, "whsec_!!", NOW),
            "the signing secret is not whsec_ and base64",
        ),
        (with(&all[..2], SECRET, NOW), "svix-signature is missing"),
        (with(&all[1..], SECRET, NOW), "svix-id is missing"),
        (
            with(&[all[0], all[2]], SECRET, NOW),
            "svix-timestamp is missing",
        ),
        (
            with(&[all[0], ("svix-timestamp", "soon"), all[2]], SECRET, NOW),
            "svix-timestamp is not a Unix time",
        ),
        (
            with(&all, SECRET, ""),
            "the host gave no time to check svix-timestamp",
        ),
        (with(&all, SECRET, "2026-01-01T00:05:01Z"), old),
        (with(&all, SECRET, "2025-12-31T23:54:59Z"), old),
        (with(&all, "whsec_b3RoZXI=", NOW), no_match),
        (
            with(&[("svix-id", "msg_2"), all[1], all[2]], SECRET, NOW),
            no_match,
        ),
    ] {
        rejected(&output, reason);
    }
    for now in ["2026-01-01T00:05:00Z", "2025-12-31T23:55:00Z"] {
        assert!(with(&all, SECRET, now).accept, "{now}");
    }
    rejected(
        &handle(&request(&all, "{}", &json!({"secret": SECRET}), NOW)),
        no_match,
    );
}
