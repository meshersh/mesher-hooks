// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! `story_update.json` is the example of
//! <https://developer.shortcut.com/api/webhook/v1#Webhook-Event-Format>, as
//! it is: the only body Shortcut documents. The other bodies are that one
//! with its actions changed, to the entities and actions the page names.

use mesher_intake_sdk::{Request, hmac_sha256_hex};
use serde_json::{Map, json};

use super::*;

const SECRET: &str = "s3cret";
const UPDATE: &str = include_str!("../fixtures/story_update.json");
/// The example's `id` and `primary_id`.
const EVENT_ID: &str = "595285dc-9c43-4b9c-a1e6-0cd9aff5b084";
const STORY: u64 = 16927;

const NOT_SIGNED: &str = "Payload-Signature is not the HMAC-SHA256 of the body under the secret";

/// A delivery of `body`, signed, to a registration with [`SECRET`].
fn delivery(body: &str) -> HandleInput {
    let mut inputs = Map::new();
    inputs.insert("secret".into(), json!(SECRET));
    let signature = hmac_sha256_hex(SECRET.as_bytes(), body.as_bytes());
    HandleInput {
        abi_version: 1,
        registration_id: "r1".into(),
        request: Request {
            method: "POST".into(),
            path: "/".into(),
            headers: [("payload-signature".to_owned(), vec![signature])].into(),
            body: body.as_bytes().to_vec(),
            ..Request::default()
        },
        inputs,
        now: String::new(),
    }
}

fn with_signature(body: &str, signature: &str) -> HandleInput {
    let mut input = delivery(body);
    input
        .request
        .headers
        .insert("payload-signature".into(), vec![signature.into()]);
    input
}

fn send(body: &str) -> Output {
    handle(&delivery(body))
}

/// The names of the events of an accepted `body`, each of which must have
/// the whole body and its own key.
fn names(body: &str) -> Vec<String> {
    let output = send(body);
    assert!(output.accept, "{output:?}");
    for event in &output.events {
        assert_eq!(event.payload, parsed(body));
        assert_eq!(event.dedup_key, format!("{EVENT_ID}/{}", event.name));
    }
    output.events.into_iter().map(|e| e.name).collect()
}

fn rejected(output: &Output, reason: &str) {
    assert_eq!(*output, Output::reject(reason));
}

fn parsed(body: &str) -> Value {
    serde_json::from_str(body).unwrap()
}

/// The example with `change` made to it.
fn edited(change: impl FnOnce(&mut Value)) -> String {
    let mut value = parsed(UPDATE);
    change(&mut value);
    value.to_string()
}

/// The example with `changes` as those of its story.
fn changing(changes: &Value) -> String {
    edited(|v| v["actions"][0]["changes"] = changes.clone())
}

/// The example with these actions, its story still the primary entity.
fn acting(actions: &Value) -> String {
    edited(|v| v["actions"] = actions.clone())
}

#[test]
fn hook_json_describes_this_intake() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}

#[test]
fn the_secret_is_required() {
    let [secret] = <[Input; 1]>::try_from(manifest().inputs).unwrap();
    assert!(secret.name == "secret" && secret.secret && secret.required && !secret.from_provider);
}

// Shortcut publishes no signature to test against; this one is Python's:
// `hmac.new(b"s3cret", story_update.json, hashlib.sha256).hexdigest()`.
#[test]
fn takes_a_signature_computed_elsewhere() {
    let signature = "2a6e377d0fba8e9fc3c4c9edc786dcfa3ba4c85552918d86aeae19184b089c43";
    let output = handle(&with_signature(UPDATE, signature));
    assert!(output.accept, "{output:?}");
    let upper = format!(" {} ", signature.to_uppercase());
    assert_eq!(handle(&with_signature(UPDATE, &upper)), output);
}

#[test]
fn a_request_with_a_wrong_signature_is_rejected() {
    let other = hmac_sha256_hex(b"other", UPDATE.as_bytes());
    for signature in ["", "abc", &other] {
        rejected(&handle(&with_signature(UPDATE, signature)), NOT_SIGNED);
    }
    let mut input = delivery(UPDATE);
    input.request.body.push(b' ');
    rejected(&handle(&input), NOT_SIGNED);
}

// Such as a webhook made without a secret, or one of Shortcut Open Agents.
#[test]
fn a_request_without_the_signature_is_rejected() {
    let mut input = delivery(UPDATE);
    input.request.headers.clear();
    rejected(
        &handle(&input),
        "Payload-Signature is missing: give the webhook a secret",
    );
}

#[test]
fn an_empty_or_missing_secret_takes_nothing() {
    let mut input = with_signature(UPDATE, &hmac_sha256_hex(b"", UPDATE.as_bytes()));
    input.inputs.insert("secret".into(), json!(""));
    rejected(&handle(&input), "no secret is set");
    input.inputs.remove("secret");
    rejected(&handle(&input), "no secret is set");
}

#[test]
fn a_body_that_is_not_an_event_is_turned_away() {
    rejected(&send("not json"), "the body is not JSON");
    assert_eq!(
        send("7"),
        Output::ignore("the body is not a Shortcut webhook event")
    );
    assert_eq!(send("{}"), Output::accept(Vec::new()));
}

#[test]
fn the_example_is_a_story_updated_moved_and_assigned() {
    assert_eq!(
        names(UPDATE),
        ["story.updated", "story.state_changed", "story.assigned"]
    );
}

#[test]
fn a_story_is_completed_when_completed_turns_true() {
    assert_eq!(
        names(&changing(
            &json!({"completed": {"new": true, "old": false}})
        )),
        ["story.updated", "story.completed"]
    );
    assert_eq!(
        names(&changing(
            &json!({"completed": {"new": false, "old": true}})
        )),
        ["story.updated"]
    );
}

#[test]
fn an_owner_removed_is_not_an_assignment() {
    for owners in [json!({"removes": ["m1"]}), json!({"adds": []}), json!(null)] {
        assert_eq!(
            names(&changing(&json!({"owner_ids": owners}))),
            ["story.updated"]
        );
    }
}

#[test]
fn stories_and_epics_are_created_updated_and_deleted() {
    for (entity, action, name) in [
        ("story", "create", "story.created"),
        ("story", "update", "story.updated"),
        ("story", "delete", "story.deleted"),
        ("epic", "create", "epic.created"),
        ("epic", "update", "epic.updated"),
        ("epic", "delete", "epic.deleted"),
    ] {
        let body = acting(&json!([{"id": STORY, "entity_type": entity, "action": action}]));
        assert_eq!(names(&body), [name]);
    }
}

#[test]
fn only_the_primary_entity_is_reported() {
    let epic = json!({"id": 1, "entity_type": "epic", "action": "update"});
    let story = json!({"id": STORY, "entity_type": "story", "action": "create"});
    assert_eq!(names(&acting(&json!([epic, story]))), ["story.created"]);
    // A primary entity the intake has no events for, such as a label.
    let label = json!({"id": STORY, "entity_type": "label", "action": "update"});
    assert_eq!(
        send(&acting(&json!([epic, label]))),
        Output::accept(Vec::new())
    );
}

#[test]
fn without_a_primary_entity_each_event_is_written_once() {
    let moved = |id: u64| {
        json!({
            "id": id, "entity_type": "story", "action": "update",
            "changes": {"workflow_state_id": {"new": 1495, "old": 1493}},
        })
    };
    let epic = json!({"id": 9, "entity_type": "epic", "action": "update"});
    let actions = json!([epic, moved(1), moved(2), moved(3)]);
    let expected = ["story.updated", "story.state_changed", "epic.updated"];
    let absent = edited(|v| {
        v.as_object_mut().unwrap().remove("primary_id");
        v["actions"] = actions.clone();
    });
    assert_eq!(names(&absent), expected);
    // Nor when it is the id of no action.
    assert_eq!(names(&acting(&actions)), expected);
}

#[test]
fn an_id_that_is_text_finds_its_action_too() {
    let body = edited(|v| {
        v["primary_id"] = json!("e-1");
        v["actions"] = json!([
            {"id": "s-1", "entity_type": "story", "action": "update"},
            {"id": "e-1", "entity_type": "epic", "action": "delete"},
        ]);
    });
    assert_eq!(names(&body), ["epic.deleted"]);
}

#[test]
fn a_field_of_another_type_does_not_refuse_the_body() {
    let body = edited(|v| {
        v["id"] = json!(null);
        v["actions"][0]["changes"] = json!([]);
        v["references"] = json!(7);
    });
    let [event] = <[EventOut; 1]>::try_from(send(&body).events).unwrap();
    assert_eq!(event.name, "story.updated");
    assert_eq!(event.dedup_key, "");
    let body = edited(|v| v["actions"] = json!("none"));
    assert_eq!(send(&body), Output::accept(Vec::new()));
}
