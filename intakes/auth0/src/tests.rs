// Copyright 2027 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

use mesher_intake_sdk::Request;

use super::*;

/// The recorded requests: their headers, signed apart from the intake (see
/// `tests/fixtures/README.md`).
const REQUESTS: &str = include_str!("../tests/fixtures/requests.json");

/// Each recorded body, by its file's name.
const BODIES: [(&str, &str); 4] = [
    (
        "user.created.json",
        include_str!("../tests/fixtures/user.created.json"),
    ),
    (
        "log.login_failed.json",
        include_str!("../tests/fixtures/log.login_failed.json"),
    ),
    (
        "log.token_exchange_succeeded.json",
        include_str!("../tests/fixtures/log.token_exchange_succeeded.json"),
    ),
    (
        "log.system_notice.json",
        include_str!("../tests/fixtures/log.system_notice.json"),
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
    assert_eq!(manifest.name, "auth0");
    let inputs: Vec<_> = manifest
        .inputs
        .iter()
        .map(|i| (i.name.as_str(), i.secret, i.required))
        .collect();
    assert_eq!(inputs, [("token", true, true), ("logTypes", false, false),]);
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

const TOKEN: &str = "example-auth0-token";
const NO_LOG: &str = "the body holds no log the registration takes";

/// `body` with the test token, to a registration that takes the log types
/// `codes`.
fn send_for(body: &str, codes: &Value) -> Output {
    let inputs = json!({"token": TOKEN, "logTypes": codes});
    handle(&request(&[("Authorization", TOKEN)], body, &inputs, NOW))
}

fn send(body: &str) -> Output {
    send_for(body, &json!([]))
}

/// A log of the type `code` with the id `id`.
fn log(id: &str, code: &str) -> Value {
    json!({"log_id": id, "data": {"type": code, "log_id": id}})
}

/// The name and the dedup key of each event of an accepted request.
fn written(output: &Output) -> Vec<(&str, &str)> {
    assert!(output.accept, "{output:?}");
    output
        .events
        .iter()
        .map(|event| (event.name.as_str(), event.dedup_key.as_str()))
        .collect()
}

#[test]
fn every_event_streams_type_is_written_under_its_name() {
    for (kind, _) in EVENTS {
        for sent in [kind.to_owned(), format!("com.auth0.{kind}")] {
            let body = json!({"specversion": "1.0", "id": "evt_1", "type": sent, "data": {}});
            let event = one(send(&body.to_string()));
            assert_eq!((event.name.as_str(), event.payload), (kind, body));
            assert_eq!(event.dedup_key, "evt_1");
        }
    }
}

#[test]
fn other_event_types_write_nothing() {
    for body in [
        r#"{"specversion": "1.0", "type": "user.renamed"}"#,
        r#"{"specversion": "1.0"}"#,
    ] {
        ignored(
            &send(body),
            "the event's type is not an Auth0 event the intake writes",
        );
    }
}

#[test]
fn every_log_type_is_written_as_what_it_is_about() {
    for (name, _, codes) in LOGS {
        for code in codes {
            let event = one(send(&log("1", code).to_string()));
            assert_eq!(event.name, name, "{code}");
            let same = LOGS
                .iter()
                .filter(|(_, _, codes)| codes.contains(code))
                .count();
            assert_eq!(same, 1, "{code}");
        }
    }
    for code in ["si", "a_type_of_tomorrow"] {
        assert_eq!(one(send(&log("1", code).to_string())).name, "log.other");
    }
}

#[test]
fn json_lines_make_an_event_per_line_with_the_line_as_payload() {
    let body = format!("{}\n{}\n", log("1", "fp"), log("2", "limit_wc"));
    let output = send(&body);
    assert_eq!(
        written(&output),
        [("log.login_failed", "1"), ("log.attack_protection", "2")]
    );
    assert_eq!(output.events[1].payload, log("2", "limit_wc"));
}

#[test]
fn a_json_array_makes_an_event_per_log_with_the_array_cut_to_it() {
    let output = send(&json!([log("1", "s"), log("2", "ss")]).to_string());
    assert_eq!(
        written(&output),
        [("log.login_succeeded", "1"), ("log.signup_succeeded", "2")]
    );
    assert_eq!(output.events[0].payload, json!([log("1", "s")]));
}

#[test]
fn a_json_object_of_logs_makes_an_event_per_log_with_the_list_cut_to_it() {
    let output = send(&json!({"logs": [log("1", "s"), log("2", "fscim")], "more": 1}).to_string());
    assert_eq!(
        written(&output),
        [("log.login_succeeded", "1"), ("log.scim", "2")]
    );
    assert_eq!(
        output.events[1].payload,
        json!({"logs": [log("2", "fscim")], "more": 1})
    );
}

#[test]
fn a_registration_may_take_some_log_types_only() {
    let body = format!("{}\n{}", log("1", "s"), log("2", "fp"));
    let codes = json!([" fp ", "pwd_leak"]);
    assert_eq!(
        written(&send_for(&body, &codes)),
        [("log.login_failed", "2")]
    );
    ignored(&send_for(&log("1", "s").to_string(), &codes), NO_LOG);
    // An event stream's event is no log.
    let event = r#"{"specversion": "1.0", "type": "user.created"}"#;
    assert_eq!(one(send_for(event, &codes)).name, "user.created");
}

#[test]
fn a_body_without_a_log_writes_nothing() {
    for body in [
        "{}",
        "[]",
        "1",
        r#"{"logs": []}"#,
        r#"{"log_id": "1", "data": {}}"#,
    ] {
        ignored(&send(body), NO_LOG);
    }
}

#[test]
fn an_event_without_an_id_has_no_dedup_key() {
    for body in [
        r#"{"data": {"type": "s"}}"#,
        r#"{"log_id": "", "data": {"type": "s"}}"#,
    ] {
        assert_eq!(one(send(body)).dedup_key, "");
    }
}

#[test]
fn writes_the_first_logs_a_host_takes_and_says_so() {
    let logs = |count: usize| {
        let lines: Vec<_> = (0..count)
            .map(|id| log(&id.to_string(), "s").to_string())
            .collect();
        lines.join("\n")
    };
    let full = send(&logs(32));
    assert_eq!((full.events.len(), full.reason.as_str()), (32, ""));
    let over = send(&logs(33));
    assert_eq!(over.events.len(), 32);
    assert_eq!(
        over.reason,
        "the request holds 33 logs: only the first 32 are written"
    );
}

#[test]
fn takes_the_token_as_typed_or_as_a_bearer_token() {
    let body = log("1", "s").to_string();
    let with = |headers: &[(&str, &str)], token: &str| {
        handle(&request(headers, &body, &json!({"token": token}), NOW))
    };
    let bearer = format!("Bearer {TOKEN}");
    for (sent, token) in [(TOKEN, TOKEN), (&bearer, TOKEN), (&bearer, &bearer)] {
        one(with(&[("Authorization", sent)], token));
    }
    let wrong = "Authorization does not hold the token";
    rejected(&with(&[], TOKEN), wrong);
    rejected(&with(&[], ""), wrong);
    rejected(&with(&[("Authorization", "")], ""), wrong);
    rejected(&with(&[("Authorization", "Bearer ")], ""), wrong);
    rejected(&with(&[("Authorization", "Bearer other")], TOKEN), wrong);
    rejected(&with(&[("Authorization", TOKEN)], &bearer), wrong);
}

#[test]
fn refuses_a_body_that_is_not_json() {
    for body in ["", "nope", "{\"log_id\": \"1\"}\nnope"] {
        rejected(&send(body), "the body is neither JSON nor JSON lines");
    }
}
