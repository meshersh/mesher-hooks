// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use hmac::{Hmac, KeyInit, Mac};
use mesher_intake_sdk::Request;
use serde_json::json;
use sha2::{Digest, Sha256};

use super::*;

/// The recorded requests: their headers, signed apart from the intake (see
/// `tests/fixtures/README.md`).
const REQUESTS: &str = include_str!("../tests/fixtures/requests.json");

/// Each recorded body, by its file's name.
const BODIES: [(&str, &str); 5] = [
    (
        "user.create.complete.json",
        include_str!("../tests/fixtures/user.create.complete.json"),
    ),
    (
        "user.login.failed.json",
        include_str!("../tests/fixtures/user.login.failed.json"),
    ),
    (
        "user.password.breach.json",
        include_str!("../tests/fixtures/user.password.breach.json"),
    ),
    (
        "user.login_id.duplicate.json",
        include_str!("../tests/fixtures/user.login_id.duplicate.json"),
    ),
    (
        "user.two-factor.method.remove.json",
        include_str!("../tests/fixtures/user.two-factor.method.remove.json"),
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
    assert_eq!(manifest.name, "fusionauth");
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

const SECRET: &str = "example-fusionauth-key";
const HEADER: &str = "X-FusionAuth-Signature-JWT";
const BODY: &str = r#"{"event": {"type": "user.create", "id": "e1"}}"#;

/// A JWT of `header` and `claims` signed HS256 with the test key.
fn jwt(header: &str, claims: &str) -> String {
    let signed = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header),
        URL_SAFE_NO_PAD.encode(claims)
    );
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(SECRET.as_bytes()).unwrap();
    mac.update(signed.as_bytes());
    format!(
        "{signed}.{}",
        URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
    )
}

/// The claims FusionAuth signs for `body`.
fn claims(body: &str) -> String {
    json!({"request_body_sha256": STANDARD.encode(Sha256::digest(body))}).to_string()
}

/// `body` with `token` in its signature header.
fn with_token(token: &str, body: &str) -> Output {
    handle(&request(
        &[(HEADER, token)],
        body,
        &json!({"secret": SECRET}),
        NOW,
    ))
}

/// `body` signed with the test key.
fn send(body: &str) -> Output {
    with_token(&jwt(r#"{"alg":"HS256"}"#, &claims(body)), body)
}

#[test]
fn every_type_is_written_as_an_event_the_manifest_declares() {
    for (kind, name) in TYPES {
        let body = json!({"event": {"type": kind, "id": "e1"}});
        let event = one(send(&body.to_string()));
        assert_eq!((event.name.as_str(), event.payload), (name, body), "{kind}");
        assert_eq!(event.dedup_key, "e1");
    }
}

#[test]
fn every_event_is_written_for_some_type() {
    for (name, _) in EVENTS {
        assert!(TYPES.iter().any(|(_, event)| *event == name), "{name}");
    }
}

#[test]
fn only_paired_types_share_an_event() {
    let renamed: Vec<_> = TYPES
        .into_iter()
        .filter(|(kind, name)| kind != name)
        .collect();
    assert_eq!(
        renamed,
        [
            ("user.loginId.duplicate.create", "user.login_id.duplicate"),
            ("user.loginId.duplicate.update", "user.login_id.duplicate"),
            (
                "user.identity-provider.link",
                "user.identity-provider.changed"
            ),
            (
                "user.identity-provider.unlink",
                "user.identity-provider.changed"
            ),
            ("cimd.registration.success", "cimd.registration"),
            ("cimd.registration.failed", "cimd.registration"),
        ]
    );
}

#[test]
fn an_event_without_an_id_has_no_dedup_key() {
    let event = one(send(r#"{"event": {"type": "user.create"}}"#));
    assert_eq!(event.dedup_key, "");
}

#[test]
fn other_or_missing_types_write_nothing() {
    for body in [
        r#"{"event": {"type": "test"}}"#,
        r#"{"event": {}}"#,
        r#"{"type": "user.create"}"#,
        "[]",
    ] {
        ignored(
            &send(body),
            "the body's event.type is not a FusionAuth event the intake writes",
        );
    }
}

#[test]
fn refuses_a_signed_body_that_is_not_json() {
    rejected(&send("nope"), "the body is not JSON");
}

#[test]
fn takes_each_hmac_algorithm() {
    let algorithms: Vec<Value> = recorded()
        .iter()
        .map(|(_, input)| {
            let token = input.request.header(HEADER).unwrap();
            let header = URL_SAFE_NO_PAD
                .decode(token.split('.').next().unwrap())
                .unwrap();
            serde_json::from_slice::<Value>(&header).unwrap()["alg"].take()
        })
        .collect();
    for algorithm in ["HS256", "HS384", "HS512"] {
        assert!(algorithms.contains(&json!(algorithm)), "{algorithm}");
    }
}

#[test]
fn refuses_what_is_not_signed_right() {
    let good = jwt(r#"{"alg":"HS256"}"#, &claims(BODY));
    let not_a_jwt = "X-FusionAuth-Signature-JWT is not a JWT";
    let no_hmac = "X-FusionAuth-Signature-JWT is not signed with an HMAC key";
    let no_match = "X-FusionAuth-Signature-JWT does not match the signing key";
    let not_the_body = "X-FusionAuth-Signature-JWT's request_body_sha256 is not the body's";
    // Signed HS256, but its header says HS512.
    let other_algorithm = jwt(r#"{"alg":"HS512"}"#, &claims(BODY));
    let (signed, _) = good.rsplit_once('.').unwrap();
    for (token, reason) in [
        ("", not_a_jwt),
        ("a.b", not_a_jwt),
        ("!.b.c", not_a_jwt),
        (&format!("{signed}.!"), not_a_jwt),
        (&jwt("nope", &claims(BODY)), not_a_jwt),
        (&jwt(r#"{"alg":"HS256"}"#, "nope"), not_a_jwt),
        (&jwt(r#"{"alg":"none"}"#, &claims(BODY)), no_hmac),
        (&jwt(r#"{"alg":"RS256"}"#, &claims(BODY)), no_hmac),
        (&jwt("{}", &claims(BODY)), no_hmac),
        (&format!("{signed}."), no_match),
        (&other_algorithm, no_match),
        (&jwt(r#"{"alg":"HS256"}"#, "{}"), not_the_body),
        (&jwt(r#"{"alg":"HS256"}"#, &claims("{}")), not_the_body),
    ] {
        rejected(&with_token(token, BODY), reason);
    }
    let with =
        |headers: &[(&str, &str)], inputs: &Value| handle(&request(headers, BODY, inputs, NOW));
    rejected(
        &with(&[], &json!({"secret": SECRET})),
        "X-FusionAuth-Signature-JWT is missing: turn on Sign events in the webhook",
    );
    rejected(
        &with(&[(HEADER, &good)], &json!({})),
        "no signing key is set",
    );
    rejected(
        &with(&[(HEADER, &good)], &json!({"secret": "another"})),
        no_match,
    );
}
