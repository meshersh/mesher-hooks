// Copyright 2027 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The fixtures are the example payloads of `YouTrack`'s documentation
//! (<https://www.jetbrains.com/help/youtrack/server/webhook-triggers.html>,
//! "Webhook Payload Structure"), copied as they are and named after their
//! `event`. The documentation gives one example for all the events of a kind
//! (`commentAdded` for the three of a comment): the others here are it with
//! another `event`.

use mesher_intake_sdk::Request;
use serde_json::{Map, json};

use super::*;

const TOKEN: &str = "0123456789abcdef0123456789abcdef";

const ISSUE_CREATED: &str = include_str!("../fixtures/issueCreated.json");
const ISSUE_UPDATED: &str = include_str!("../fixtures/issueUpdated.json");
const ISSUE_DELETED: &str = include_str!("../fixtures/issueDeleted.json");
const COMMENT_ADDED: &str = include_str!("../fixtures/commentAdded.json");
const WORK_ITEM_ADDED: &str = include_str!("../fixtures/workItemAdded.json");
const ATTACHMENT_ADDED: &str = include_str!("../fixtures/issueAttachmentAdded.json");

const NO_TOKEN: &str = "the token header (X-YouTrack-Token, or the one the registration names) \
                        does not match the token";

/// A delivery of `body` with [`TOKEN`] in `header`, to a registration with
/// `more` inputs besides its token.
fn delivery(header: &str, more: &Value, body: &str) -> HandleInput {
    let mut inputs = Map::new();
    inputs.insert("token".into(), json!(TOKEN));
    inputs.extend(more.as_object().unwrap().clone());
    HandleInput {
        abi_version: 1,
        registration_id: "r1".into(),
        request: Request {
            method: "POST".into(),
            path: "/".into(),
            headers: [(header.to_lowercase(), vec![TOKEN.to_owned()])].into(),
            body: body.into(),
            ..Request::default()
        },
        inputs,
        now: String::new(),
    }
}

fn send(body: &str) -> Output {
    handle(&delivery(TOKEN_HEADER, &json!({}), body))
}

/// What comes of `body` for a registration with the inputs `filters`.
fn filtered(filters: &Value, body: &str) -> Output {
    handle(&delivery(TOKEN_HEADER, filters, body))
}

/// `fixture` with its field `name` set to `value`.
fn with(fixture: &str, name: &str, value: Value) -> String {
    let mut body = parsed(fixture);
    body[name] = value;
    body.to_string()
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
    assert_eq!(manifest.name, "youtrack");
    let [token, header, projects, fields] = <[Input; 4]>::try_from(manifest.inputs).unwrap();
    assert!(token.name == "token" && token.secret && token.required);
    assert!(token.label.contains("32 characters"));
    assert!(header.name == "tokenHeader" && !header.required);
    assert_eq!(projects.name, "projects");
    assert_eq!(fields.name, "fields");
    assert_eq!(manifest.events.len(), 11);
}

#[test]
fn hook_json_describes_this_intake() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}

#[test]
fn a_request_without_the_token_is_rejected() {
    let mut input = delivery(TOKEN_HEADER, &json!({}), ISSUE_CREATED);
    for wrong in ["", "wrong", &TOKEN[1..], &TOKEN.to_uppercase()] {
        let header = vec![wrong.to_owned()];
        input
            .request
            .headers
            .insert("x-youtrack-token".into(), header);
        rejected(&handle(&input), NO_TOKEN);
    }
    input.request.headers.clear();
    rejected(&handle(&input), NO_TOKEN);
    // No token to compare with: not even an empty header passes.
    input.inputs.insert("token".into(), json!(""));
    rejected(&handle(&input), NO_TOKEN);
    input.inputs.clear();
    rejected(&handle(&input), NO_TOKEN);
}

#[test]
fn the_token_comes_in_the_header_the_registration_names() {
    let named = json!({"tokenHeader": " X-Hook-Token "});
    let input = delivery("X-Hook-Token", &named, ISSUE_CREATED);
    assert_eq!(one(handle(&input)).name, "issue.created");
    // Then no longer in the default one, which an empty name stands for.
    let input = delivery(TOKEN_HEADER, &named, ISSUE_CREATED);
    rejected(&handle(&input), NO_TOKEN);
    let input = delivery(TOKEN_HEADER, &json!({"tokenHeader": " "}), ISSUE_CREATED);
    assert_eq!(one(handle(&input)).name, "issue.created");
}

#[test]
fn a_body_that_is_no_webhook_writes_nothing() {
    rejected(&send("not json"), "the body is not JSON");
    for body in ["[1]", "{}", r#"{"event": 1}"#] {
        assert_eq!(
            send(body),
            Output::ignore("the body is not a YouTrack webhook")
        );
    }
    none(&send(r#"{"event": "issueExploded"}"#));
}

#[test]
fn an_issue_is_written_as_it_was_sent() {
    for (fixture, event, name) in [
        (ISSUE_CREATED, "issueCreated", "issue.created"),
        (ISSUE_UPDATED, "issueUpdated", "issue.updated"),
        (ISSUE_DELETED, "issueDeleted", "issue.deleted"),
    ] {
        assert_eq!(
            one(send(fixture)),
            EventOut {
                name: name.into(),
                dedup_key: format!("{event}/2-123/2024-12-10T12:00:00.000Z"),
                payload: parsed(fixture),
            }
        );
    }
}

#[test]
fn an_item_is_keyed_by_its_id_or_its_place() {
    for (fixture, event, name, id) in [
        (
            COMMENT_ADDED,
            "commentAdded",
            "comment.created",
            "comment-id",
        ),
        (
            COMMENT_ADDED,
            "commentUpdated",
            "comment.updated",
            "comment-id",
        ),
        (
            COMMENT_ADDED,
            "commentDeleted",
            "comment.deleted",
            "comment-id",
        ),
        (WORK_ITEM_ADDED, "workItemAdded", "work_item.created", "0"),
        (WORK_ITEM_ADDED, "workItemUpdated", "work_item.updated", "0"),
        (WORK_ITEM_ADDED, "workItemDeleted", "work_item.deleted", "0"),
        (
            ATTACHMENT_ADDED,
            "issueAttachmentAdded",
            "attachment.created",
            "0",
        ),
        (
            ATTACHMENT_ADDED,
            "issueAttachmentDeleted",
            "attachment.deleted",
            "0",
        ),
    ] {
        let body = with(fixture, "event", json!(event));
        assert_eq!(
            one(send(&body)),
            EventOut {
                name: name.into(),
                dedup_key: format!("{event}/2-123/2024-12-10T12:00:00.000Z/{id}"),
                payload: parsed(&body),
            }
        );
    }
}

#[test]
fn each_item_of_a_list_is_an_event_with_only_that_item() {
    // The app sends a work item's id, which the documentation leaves out.
    let (first, second) = (json!({"id": "115-1"}), json!({"id": 7}));
    let body = with(WORK_ITEM_ADDED, "workItems", json!([first, second]));
    let key = "workItemAdded/2-123/2024-12-10T12:00:00.000Z";
    let only = |item: Value| parsed(&with(WORK_ITEM_ADDED, "workItems", json!([item])));
    assert_eq!(
        send(&body),
        Output::accept(vec![
            EventOut::new("work_item.created", only(first)).dedup_key(format!("{key}/115-1")),
            EventOut::new("work_item.created", only(second)).dedup_key(format!("{key}/7")),
        ])
    );
}

#[test]
fn a_body_without_items_is_one_event_as_it_was_sent() {
    for list in [json!([]), json!(null), json!("none")] {
        let body = with(COMMENT_ADDED, "comments", list);
        let event = one(send(&body));
        assert_eq!(event.name, "comment.created");
        assert_eq!(event.payload, parsed(&body));
    }
    let bare = r#"{"event": "commentDeleted"}"#;
    assert_eq!(
        one(send(bare)),
        EventOut::new("comment.deleted", parsed(bare)).dedup_key("commentDeleted//")
    );
}

#[test]
fn more_than_32_items_are_cut_and_said_to_be() {
    let files = |count: usize| {
        let file = parsed(ATTACHMENT_ADDED)["attachments"][0].clone();
        with(ATTACHMENT_ADDED, "attachments", json!(vec![file; count]))
    };
    let output = send(&files(32));
    assert_eq!((output.events.len(), output.reason.as_str()), (32, ""));
    let output = send(&files(33));
    assert!(output.accept);
    assert_eq!(output.events.len(), 32);
    assert_eq!(
        output.reason,
        "the request holds 33 attachments: only the first 32 are written"
    );
    let mut keys: Vec<_> = output.events.iter().map(|e| &e.dedup_key).collect();
    keys.sort_unstable();
    keys.dedup();
    assert_eq!(keys.len(), 32, "two events share a key");
}

#[test]
fn projects_narrow_by_short_name() {
    let project = json!({"id": "0-1", "name": "Payments", "shortName": "PAY"});
    let body = with(COMMENT_ADDED, "project", project);
    let event = one(filtered(&json!({"projects": ["OPS", " pay "]}), &body));
    assert_eq!(event.name, "comment.created");
    none(&filtered(&json!({"projects": ["Payments"]}), &body));
    let nameless = with(COMMENT_ADDED, "project", Value::Null);
    none(&filtered(&json!({"projects": ["PAY"]}), &nameless));
}

#[test]
fn fields_narrow_updates_only() {
    let summary = json!({"fields": ["State", "Summary"]});
    let state = json!({"fields": ["State"]});
    assert_eq!(one(filtered(&summary, ISSUE_UPDATED)).name, "issue.updated");
    none(&filtered(&state, ISSUE_UPDATED));
    none(&filtered(
        &state,
        &with(ISSUE_UPDATED, "changedFields", Value::Null),
    ));
    // Other events name no changed fields, and pass.
    assert_eq!(one(filtered(&state, ISSUE_CREATED)).name, "issue.created");
    assert_eq!(one(filtered(&state, COMMENT_ADDED)).name, "comment.created");
}
