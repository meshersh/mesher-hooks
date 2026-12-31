// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The fixture is the "Example Webhook Request" of Todoist's documentation
//! (<https://developer.todoist.com/api/v1/#tag/Webhooks>), its body copied as
//! it is. The documentation does not say under which client secret its
//! example is signed, so the expected signature is Python's. It has no
//! example for the other events: their `event_data` here is the object the
//! documentation says they carry, cut to the fields the intake reads.

use mesher_intake_sdk::{Request, hmac_sha256_hex};
use serde_json::{Map, json};

use super::*;

const SECRET: &str = "0123456789abcdef0123456789abcdef";
const ITEM_ADDED: &str = include_str!("../fixtures/item_added.json");
const DELIVERY: &str = "0f1c2a3b-delivery";

/// [`SIGNATURE_HEADER`] of [`ITEM_ADDED`] under [`SECRET`], from Python:
/// `base64.b64encode(hmac.new(secret, body, "sha256").digest())`.
const ITEM_ADDED_SIGNATURE: &str = "4wuUu/B6oWMmwThCY94FRnks9p1o2EN7vD0YVZ6f4Qg=";

const NOT_SIGNED: &str =
    "X-Todoist-Hmac-SHA256 is not the signature of the body under the client secret";

/// The base64 HMAC-SHA256 of `body` under `secret`, as Todoist signs.
fn signature(secret: &str, body: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(body.as_bytes());
    STANDARD.encode(mac.finalize().into_bytes())
}

/// A delivery of `body` signed with [`SECRET`], to a registration with
/// `filters` besides its secret.
fn delivery(body: &str, filters: &Value) -> HandleInput {
    let mut inputs = Map::new();
    inputs.insert("clientSecret".into(), json!(SECRET));
    inputs.extend(filters.as_object().unwrap().clone());
    let mut input = HandleInput {
        abi_version: 1,
        registration_id: "r1".into(),
        request: Request {
            method: "POST".into(),
            path: "/".into(),
            body: body.into(),
            ..Request::default()
        },
        inputs,
        now: String::new(),
    };
    set(&mut input, SIGNATURE_HEADER, &signature(SECRET, body));
    set(&mut input, DELIVERY_HEADER, DELIVERY);
    input
}

/// Sets the header `name`, as a host gives it: by its lowercase name.
fn set(input: &mut HandleInput, name: &str, value: &str) {
    input
        .request
        .headers
        .insert(name.to_lowercase(), vec![value.to_owned()]);
}

fn send(body: &str) -> Output {
    handle(&delivery(body, &json!({})))
}

/// What comes of the event `name` about `data`, with `filters`.
fn filtered(filters: &Value, name: &str, data: &Value) -> Output {
    let body = json!({"event_name": name, "event_data": data}).to_string();
    handle(&delivery(&body, filters))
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
fn declares_its_inputs_and_events() {
    let manifest = manifest();
    assert_eq!(manifest.name, "todoist");
    let [secret, projects, labels] = <[Input; 3]>::try_from(manifest.inputs).unwrap();
    assert_eq!(secret.name, "clientSecret");
    assert!(secret.secret && secret.required && secret.from_provider);
    assert_eq!(projects.name, "projects");
    assert_eq!(labels.name, "labels");
    assert_eq!(manifest.events.len(), 25);
}

#[test]
fn hook_json_describes_this_intake() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}

#[test]
fn the_documented_example_is_a_task_created() {
    let mut input = delivery(ITEM_ADDED, &json!({}));
    set(&mut input, SIGNATURE_HEADER, ITEM_ADDED_SIGNATURE);
    assert_eq!(
        one(handle(&input)),
        EventOut {
            name: "task.created".into(),
            dedup_key: DELIVERY.into(),
            payload: parsed(ITEM_ADDED),
        }
    );
}

#[test]
fn a_request_that_todoist_did_not_sign_is_rejected() {
    let hex = hmac_sha256_hex(SECRET.as_bytes(), ITEM_ADDED.as_bytes());
    for wrong in [
        "",
        "not base64!",
        &hex,
        &signature(SECRET, "{}"),
        &signature("another secret", ITEM_ADDED),
        ITEM_ADDED_SIGNATURE.trim_end_matches('='),
    ] {
        let mut input = delivery(ITEM_ADDED, &json!({}));
        set(&mut input, SIGNATURE_HEADER, wrong);
        rejected(&handle(&input), NOT_SIGNED);
    }
    let mut unsigned = delivery(ITEM_ADDED, &json!({}));
    unsigned.request.headers.clear();
    rejected(&handle(&unsigned), NOT_SIGNED);
}

#[test]
fn an_empty_or_missing_secret_accepts_nothing() {
    let mut input = delivery(ITEM_ADDED, &json!({"clientSecret": ""}));
    set(&mut input, SIGNATURE_HEADER, &signature("", ITEM_ADDED));
    rejected(&handle(&input), NOT_SIGNED);
    input.inputs.clear();
    rejected(&handle(&input), NOT_SIGNED);
}

#[test]
fn a_signed_body_that_is_no_event_writes_nothing() {
    rejected(&send("not json"), "the body is not JSON");
    for body in ["[1]", "{}", r#"{"event_name": 1}"#] {
        assert_eq!(
            send(body),
            Output::ignore("the body is not a Todoist event")
        );
    }
    none(&send(r#"{"event_name": "item:exploded"}"#));
}

#[test]
fn each_event_name_has_its_event() {
    for (sent, name) in [
        ("item:updated", "task.updated"),
        ("item:deleted", "task.deleted"),
        ("item:completed", "task.completed"),
        ("item:uncompleted", "task.reopened"),
        ("note:added", "comment.created"),
        ("note:updated", "comment.updated"),
        ("note:deleted", "comment.deleted"),
        ("project:added", "project.created"),
        ("project:updated", "project.updated"),
        ("project:deleted", "project.deleted"),
        ("project:archived", "project.archived"),
        ("project:unarchived", "project.restored"),
        ("section:added", "section.created"),
        ("section:updated", "section.updated"),
        ("section:deleted", "section.deleted"),
        ("section:archived", "section.archived"),
        ("section:unarchived", "section.restored"),
        ("label:added", "label.created"),
        ("label:updated", "label.updated"),
        ("label:deleted", "label.deleted"),
        ("filter:added", "filter.created"),
        ("filter:updated", "filter.updated"),
        ("filter:deleted", "filter.deleted"),
        ("reminder:fired", "reminder.fired"),
    ] {
        // Data of any shape: the intake does not need it to name the event.
        assert_eq!(one(filtered(&json!({}), sent, &Value::Null)).name, name);
    }
}

// Todoist takes mesher's 202 for a failure and sends the same body again
// with the same delivery id.
#[test]
fn a_notification_sent_again_has_the_same_key() {
    assert_eq!(
        one(send(ITEM_ADDED)).dedup_key,
        one(send(ITEM_ADDED)).dedup_key
    );
    let mut another = delivery(ITEM_ADDED, &json!({}));
    set(&mut another, DELIVERY_HEADER, "another");
    assert_eq!(one(handle(&another)).dedup_key, "another");
}

#[test]
fn without_a_usable_delivery_id_the_signature_is_the_key() {
    for id in ["", &"x".repeat(256)] {
        let mut input = delivery(ITEM_ADDED, &json!({}));
        set(&mut input, DELIVERY_HEADER, id);
        assert_eq!(one(handle(&input)).dedup_key, ITEM_ADDED_SIGNATURE);
    }
}

#[test]
fn projects_narrow_by_the_project_an_event_names() {
    let filters = json!({"projects": ["other", " 6XR4H993xv8H5qCR "]});
    assert_eq!(
        one(handle(&delivery(ITEM_ADDED, &filters))).name,
        "task.created"
    );
    none(&handle(&delivery(
        ITEM_ADDED,
        &json!({"projects": ["other"]}),
    )));
    // A section names its project; a project is its own.
    let of_project = json!({"id": "s1", "project_id": "other"});
    assert_eq!(
        one(filtered(&filters, "section:added", &of_project)).name,
        "section.created"
    );
    let project = json!({"id": "other", "parent_id": null});
    assert_eq!(
        one(filtered(&filters, "project:archived", &project)).name,
        "project.archived"
    );
    none(&filtered(
        &filters,
        "project:archived",
        &json!({"id": "p9", "project_id": "other"}),
    ));
    // A comment on a task and a label name no project.
    none(&filtered(&filters, "note:added", &json!({"item_id": "t1"})));
    none(&filtered(&filters, "label:added", &json!({"id": "other"})));
}

#[test]
fn labels_narrow_tasks_only() {
    let filters = json!({"labels": ["Food", "Shopping"]});
    let task = json!({"labels": [1, "Shopping"]});
    assert_eq!(
        one(filtered(&filters, "item:completed", &task)).name,
        "task.completed"
    );
    // Labels that are others, none, or not a list.
    none(&filtered(
        &filters,
        "item:added",
        &json!({"labels": ["Work"]}),
    ));
    none(&handle(&delivery(ITEM_ADDED, &filters)));
    none(&filtered(&filters, "item:added", &json!({"labels": null})));
    // A comment is not a task.
    assert_eq!(
        one(filtered(&filters, "note:added", &json!({"id": "n1"}))).name,
        "comment.created"
    );
}
