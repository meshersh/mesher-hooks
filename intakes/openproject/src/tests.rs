// Copyright 2027 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The bodies in `fixtures/` are put together the way `OpenProject`'s
//! `RepresentedWebhookJob#request_body` does: the `action`, the resource
//! under its key and, for a work package, the `actor`. The resources are the
//! examples of its `APIv3` description, as they are
//! (<https://github.com/opf/openproject/tree/dev/docs/api/apiv3/components>):
//!
//! - `work_package_updated.json`: `examples/work_package_simple_response.yml`,
//!   its actor `examples/user-response.yml`
//! - `work_package_comment.json`: `examples/activity_response.yml`
//! - `project_created.json`: `examples/project.yml`
//! - `time_entry_created.json`: `schemas/time_entry_model.yml`
//! - `attachment_created.json`: `schemas/attachment_model.yml`
//!
//! Their signatures were computed apart from the intake, with Python:
//! `"sha1=" + hmac.new(b"s3cret", body, hashlib.sha1).hexdigest()`.

use mesher_intake_sdk::Request;
use serde_json::{Map, json};

use super::*;

const SECRET: &str = "s3cret";

const WORK_PACKAGE_UPDATED: &str = include_str!("../fixtures/work_package_updated.json");
const WORK_PACKAGE_COMMENT: &str = include_str!("../fixtures/work_package_comment.json");
const PROJECT_CREATED: &str = include_str!("../fixtures/project_created.json");
const TIME_ENTRY_CREATED: &str = include_str!("../fixtures/time_entry_created.json");
const ATTACHMENT_CREATED: &str = include_str!("../fixtures/attachment_created.json");

/// A request with `body` and, when given, the `X-OP-Signature` `signature`,
/// to a registration whose secret is `secret`.
fn request(body: &str, signature: Option<&str>, secret: &str) -> Output {
    let mut inputs = Map::new();
    inputs.insert("secret".into(), json!(secret));
    handle(&HandleInput {
        abi_version: 1,
        registration_id: "r1".into(),
        request: Request {
            method: "POST".into(),
            path: "/".into(),
            headers: signature
                .map(|value| ("x-op-signature".to_owned(), vec![value.to_owned()]))
                .into_iter()
                .collect(),
            body: body.as_bytes().to_vec(),
            ..Request::default()
        },
        inputs,
        now: String::new(),
    })
}

/// The `X-OP-Signature` of `body` under `key`.
fn sign(key: &str, body: &str) -> String {
    let mut mac = <Hmac<Sha1> as KeyInit>::new_from_slice(key.as_bytes()).unwrap();
    mac.update(body.as_bytes());
    let hex: Vec<String> = mac
        .finalize()
        .into_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("sha1={}", hex.concat())
}

/// `body` sent as `OpenProject` signs it.
fn send(body: &str) -> Output {
    request(body, Some(&sign(SECRET, body)), SECRET)
}

/// The single event of an accepted request, which the manifest declares.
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

/// `body` with the value at the JSON pointer `path` set to `value`.
fn with(body: &str, path: &str, value: Value) -> String {
    let mut json: Value = serde_json::from_str(body).unwrap();
    *json.pointer_mut(path).unwrap() = value;
    json.to_string()
}

#[test]
fn hook_json_describes_this_intake() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}

#[test]
fn the_manifest_declares_its_secret_and_events() {
    let manifest = manifest();
    assert_eq!(manifest.name, "openproject");
    assert!(manifest.icon.starts_with("data:image/svg+xml;base64,"));
    let inputs: Vec<_> = manifest
        .inputs
        .iter()
        .map(|i| (i.name.as_str(), i.secret, i.required, i.from_provider))
        .collect();
    assert_eq!(inputs, [("secret", true, true, false)]);
    let events: Vec<_> = manifest.events.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(
        events,
        [
            "work_package.created",
            "work_package.updated",
            "comment.created",
            "comment.internal_created",
            "project.created",
            "project.updated",
            "time_entry.created",
            "attachment.created",
        ]
    );
}

#[test]
fn each_request_writes_its_event_with_the_body_as_sent() {
    for (body, signature, name, key) in [
        (
            WORK_PACKAGE_UPDATED,
            "sha1=d2713c98d764b6ba80a9cb7c574142e71a7c7746",
            "work_package.updated",
            "work_package:updated/1528/2014-08-29T12:44:41.981Z/14",
        ),
        (
            WORK_PACKAGE_COMMENT,
            "sha1=d7a9b6b07dc9369a4e40c09aa36a4aa36de67c61",
            "comment.created",
            "work_package_comment:comment/1478/2025-04-17T13:54:40.737Z",
        ),
        (
            PROJECT_CREATED,
            "sha1=d2929a9310891575de91bd0dfaafdd91834679ac",
            "project.created",
            "project:created/1/2014-05-21T08:51:20.396Z",
        ),
        (
            TIME_ENTRY_CREATED,
            "sha1=38bb4c5fb74b96c419a42d8449f42d02661b3d1a",
            "time_entry.created",
            "time_entry:created/42/2023-01-11T13:58:24.927Z",
        ),
        (
            ATTACHMENT_CREATED,
            "sha1=9cafe88133dc3934b319a09f145eda63480d57b6",
            "attachment.created",
            "attachment:created/1/2014-05-21T08:51:20.396Z",
        ),
    ] {
        assert_eq!(
            one(request(body, Some(signature), SECRET)),
            EventOut {
                name: name.into(),
                dedup_key: key.into(),
                payload: serde_json::from_str(body).unwrap(),
            },
            "{name}"
        );
    }
}

#[test]
fn the_other_actions_of_a_resource_are_their_own_events() {
    for (body, action, name) in [
        (
            WORK_PACKAGE_UPDATED,
            "work_package:created",
            "work_package.created",
        ),
        (
            WORK_PACKAGE_COMMENT,
            "work_package_comment:internal_comment",
            "comment.internal_created",
        ),
        (PROJECT_CREATED, "project:updated", "project.updated"),
    ] {
        let event = one(send(&with(body, "/action", json!(action))));
        assert_eq!(event.name, name);
        // The action is in the key: a work package created and updated at
        // the same time are two events.
        assert_ne!(event.dedup_key, one(send(body)).dedup_key);
    }
}

#[test]
fn two_actors_changes_of_the_same_state_are_two_events() {
    let key = |body: &str| one(send(body)).dedup_key;
    let other = with(WORK_PACKAGE_UPDATED, "/actor/id", json!(15));
    assert_eq!(
        key(&other),
        "work_package:updated/1528/2014-08-29T12:44:41.981Z/15"
    );
    // `OpenProject` leaves the actor out when it does not know it.
    let unknown = with(WORK_PACKAGE_UPDATED, "/actor", Value::Null);
    assert_eq!(
        key(&unknown),
        "work_package:updated/1528/2014-08-29T12:44:41.981Z"
    );
}

#[test]
fn a_resource_without_id_or_time_writes_its_event_without_a_key() {
    for body in [
        r#"{"action":"project:updated"}"#,
        r#"{"action":"project:updated","project":null}"#,
        r#"{"action":"project:updated","project":{"updatedAt":"2014-05-21T08:51:20.396Z"}}"#,
        r#"{"action":"project:updated","project":{"id":"1","updatedAt":"2014-05-21T08:51:20.396Z"}}"#,
        r#"{"action":"project:updated","project":{"id":1,"updatedAt":null}}"#,
    ] {
        let event = one(send(body));
        assert_eq!(
            (event.name.as_str(), event.dedup_key.as_str()),
            ("project.updated", ""),
            "{body}"
        );
    }
}

#[test]
fn an_action_the_intake_does_not_know_writes_nothing() {
    for body in [
        r#"{"action":"work_package:deleted"}"#,
        r#"{"action":7}"#,
        "{}",
        "[]",
    ] {
        assert_eq!(
            send(body),
            Output::ignore("the body's action is not an OpenProject event the intake writes"),
            "{body}"
        );
    }
}

#[test]
fn a_signed_body_that_is_not_json_is_refused() {
    assert_eq!(send("not json"), Output::reject("the body is not JSON"));
}

#[test]
fn a_wrong_signature_is_refused() {
    let wrong = Output::reject("X-OP-Signature does not match the signature secret");
    let body = PROJECT_CREATED;
    let right = sign(SECRET, body);
    // Hex reads the same in any case.
    one(request(
        body,
        Some(&right.to_uppercase().replacen("SHA1", "sha1", 1)),
        SECRET,
    ));
    for signature in [
        "",
        "sha1=",
        // Without its scheme, under another one, or cut short.
        right.strip_prefix("sha1=").unwrap(),
        &right.replacen("sha1", "sha256", 1),
        &right[..right.len() - 1],
        &sign("other", body),
        &sign(SECRET, "{}"),
    ] {
        assert_eq!(request(body, Some(signature), SECRET), wrong, "{signature}");
    }
}

#[test]
fn an_unsigned_request_is_refused_and_told_why() {
    assert_eq!(
        request(PROJECT_CREATED, None, SECRET),
        Output::reject(
            "X-OP-Signature is missing: give the OpenProject webhook a signature secret"
        )
    );
}

#[test]
fn an_empty_secret_never_matches() {
    let signature = sign("", PROJECT_CREATED);
    assert!(!request(PROJECT_CREATED, Some(&signature), "").accept);
}
