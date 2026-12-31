// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The fixtures are the example payloads of Wrike's documentation
//! (<https://developers.wrike.com/docs/webhooks>), copied as they are: the
//! one of each event type from the "Event Types" table, named after it (most
//! are written there as the bare object), `sample_array.json` from "Sample
//! Payloads" and `customized_payload.json` from "Sample webhook payload (with
//! additional fields)".

use mesher_intake_sdk::Request;
use serde_json::{Map, json};

use super::*;

const TOKEN: &str = "t0ken";
const SAMPLE_ARRAY: &str = include_str!("../fixtures/sample_array.json");
const CUSTOMIZED: &str = include_str!("../fixtures/customized_payload.json");

const NO_TOKEN: &str = "the URL's token parameter does not match the token";

/// A delivery whose URL has the token `sent`, with the header [`ID_HEADER`]
/// `id`, to a registration with the token [`TOKEN`].
fn delivery(sent: Option<&str>, id: Option<&str>, body: &str) -> HandleInput {
    let mut inputs = Map::new();
    inputs.insert("token".into(), json!(TOKEN));
    HandleInput {
        abi_version: 1,
        registration_id: "r1".into(),
        request: Request {
            method: "POST".into(),
            path: "/".into(),
            query: sent
                .map(|token| (TOKEN_PARAM.to_owned(), vec![token.to_owned()]))
                .into_iter()
                .collect(),
            headers: id
                .map(|id| ("idempotency-key".to_owned(), vec![id.to_owned()]))
                .into_iter()
                .collect(),
            body: body.into(),
        },
        inputs,
        now: String::new(),
    }
}

/// What comes of `body`, with the `Idempotency-Key` `k1`.
fn send(body: &str) -> Output {
    handle(&delivery(Some(TOKEN), Some("k1"), body))
}

/// The documented example of the event type `kind`.
fn fixture(kind: &str) -> String {
    let path = format!("{}/fixtures/{kind}.json", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{path}: {error}"))
}

fn rejected(output: &Output, reason: &str) {
    assert_eq!(*output, Output::reject(reason));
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
    assert_eq!(*output, Output::accept(Vec::new()));
}

/// `body` as JSON: what an event's payload is.
fn parsed(body: &str) -> Value {
    serde_json::from_str(body).unwrap()
}

#[test]
fn declares_the_token_and_the_events() {
    let manifest = manifest();
    assert_eq!(manifest.name, "wrike");
    let [token] = <[Input; 1]>::try_from(manifest.inputs).unwrap();
    assert!(token.name == "token" && token.secret && token.required);
    let mut names: Vec<_> = manifest.events.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names.len(), 45);
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), 45, "two event types write the same event");
}

#[test]
fn hook_json_describes_this_intake() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}

#[test]
fn a_request_without_the_token_is_rejected() {
    for sent in [None, Some(""), Some("wrong"), Some("t0ke")] {
        rejected(&handle(&delivery(sent, None, SAMPLE_ARRAY)), NO_TOKEN);
    }
    let mut unset = delivery(Some(""), None, SAMPLE_ARRAY);
    unset.inputs.insert("token".into(), json!(""));
    rejected(&handle(&unset), NO_TOKEN);
    unset.inputs.clear();
    rejected(&handle(&unset), NO_TOKEN);
}

#[test]
fn the_check_of_a_webhook_with_a_secret_is_refused_with_the_way_out() {
    let check = r#"{"requestType": "WebHook secret verification"}"#;
    let output = send(check);
    assert!(!output.accept);
    assert!(
        output.reason.contains("without the secret parameter"),
        "{}",
        output.reason
    );
    // Only for a request with the token.
    rejected(&handle(&delivery(None, None, check)), NO_TOKEN);
}

#[test]
fn a_body_that_is_no_list_of_events_writes_nothing() {
    rejected(&send("not json"), "the body is not JSON");
    assert_eq!(
        send("1"),
        Output::ignore("the body is not a list of Wrike events")
    );
    for body in [
        "[]",
        "{}",
        r#"[1, null, {"eventType": 1}, {"eventType": "TaskExploded"}]"#,
    ] {
        none(&send(body));
    }
}

#[test]
fn the_documented_array_is_a_task_created() {
    assert_eq!(
        one(send(SAMPLE_ARRAY)),
        EventOut {
            name: "task.created".into(),
            dedup_key: "TaskCreated/0/k1".into(),
            payload: parsed(SAMPLE_ARRAY),
        }
    );
}

#[test]
fn a_bare_object_is_taken_as_it_is() {
    assert_eq!(
        one(send(CUSTOMIZED)),
        EventOut {
            name: "task.custom_field_changed".into(),
            dedup_key: "TaskCustomFieldChanged/0/k1".into(),
            payload: parsed(CUSTOMIZED),
        }
    );
}

#[test]
fn every_documented_example_writes_its_event() {
    for (kind, name, _) in EVENTS {
        let body = fixture(kind);
        let event = one(send(&body));
        assert_eq!(event.name, name);
        assert_eq!(event.payload, parsed(&body));
    }
}

#[test]
fn types_are_named_after_what_happened() {
    for (kind, name) in [
        ("TaskImportanceChanged", "task.priority_changed"),
        ("TaskResponsiblesAdded", "task.assigned"),
        ("TaskResponsiblesRemoved", "task.unassigned"),
        ("TaskSharedsAdded", "task.shared"),
        ("CommentAdded", "comment.created"),
        ("FolderCommentAdded", "folder_comment.created"),
        ("AttachmentAdded", "attachment.created"),
        ("ProjectStatusChanged", "project.status_changed"),
        ("TaskApprovalDecisionReset", "task.approval_decision_reset"),
        ("WorkItemTypeChanged", "work_item.type_changed"),
    ] {
        assert_eq!(one(send(&fixture(kind))).name, name);
    }
}

#[test]
fn each_change_of_a_request_is_an_event_with_only_that_change() {
    let created = parsed(&fixture("TaskCreated"));
    let status = parsed(&fixture("TaskStatusChanged"));
    let body = json!([created, {"eventType": "TaskExploded"}, status, created]);
    let output = send(&body.to_string());
    assert_eq!(
        output,
        Output::accept(vec![
            EventOut::new("task.created", json!([created])).dedup_key("TaskCreated/0/k1"),
            EventOut::new("task.status_changed", json!([status]))
                .dedup_key("TaskStatusChanged/2/k1"),
            EventOut::new("task.created", json!([created])).dedup_key("TaskCreated/3/k1"),
        ])
    );
}

// The hash is Python's: hmac.new(b"TaskCreated", item, "sha256").hexdigest()
// of the change as JSON with sorted keys and no spaces.
#[test]
fn without_a_usable_idempotency_key_the_change_is_hashed() {
    let expected = "TaskCreated/0/5f9e2eeb9d5fc832028fccb35a85a44c5f0db85c35fcb14e270b487cb18fe4fb";
    let long = "x".repeat(201);
    for id in [None, Some(""), Some(long.as_str())] {
        let event = one(handle(&delivery(Some(TOKEN), id, SAMPLE_ARRAY)));
        assert_eq!(event.dedup_key, expected);
    }
    // Another change of the same type has another key.
    let later = SAMPLE_ARRAY.replace("2016-10-10", "2016-10-11");
    let event = one(handle(&delivery(Some(TOKEN), None, &later)));
    assert_ne!(event.dedup_key, expected);
}

#[test]
fn a_key_fits_the_255_bytes_a_host_takes() {
    let id = "x".repeat(MAX_ID);
    for (kind, ..) in EVENTS {
        let body = json!([{"eventType": kind}]).to_string();
        let event = one(handle(&delivery(Some(TOKEN), Some(&id), &body)));
        assert!(event.dedup_key.ends_with(&id));
        assert!(event.dedup_key.len() <= 245, "{}", event.dedup_key);
    }
}

#[test]
fn more_than_32_changes_are_cut_and_said_to_be() {
    let created = parsed(&fixture("TaskCreated"));
    let output = send(&Value::Array(vec![created.clone(); 32]).to_string());
    assert_eq!((output.events.len(), output.reason.as_str()), (32, ""));
    let output = send(&Value::Array(vec![created; 40]).to_string());
    assert!(output.accept);
    assert_eq!(output.events.len(), 32);
    assert_eq!(
        output.reason,
        "the request holds 40 events: only the first 32 are written"
    );
}
