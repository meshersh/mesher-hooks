// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The fixtures are from Basecamp's API documentation,
//! <https://github.com/basecamp/bc3-api/blob/master/sections/webhooks.md>, as
//! it has them: `message_created.json` is its example payload,
//! `todo_completed.json` the request body of the delivery in "Get a webhook",
//! and `kanban_card_assignment_changed.json` its example of an assignment's
//! `kind` and `details` (it shows no other field).

use mesher_hook_sdk::Request;
use serde_json::{Map, json};

use super::*;

const TOKEN: &str = "t0ken";
const NO_TOKEN: &str = "the URL's token parameter does not match the token";

const MESSAGE: &str = include_str!("../fixtures/message_created.json");
const COMPLETED: &str = include_str!("../fixtures/todo_completed.json");
const ASSIGNMENT: &str = include_str!("../fixtures/kanban_card_assignment_changed.json");

/// A delivery whose URL has the token `sent`, to a registration with the
/// token [`TOKEN`] that takes `projects`.
fn delivery(sent: Option<&str>, projects: &[&str], body: &str) -> HandleInput {
    let mut inputs = Map::new();
    inputs.insert("token".into(), json!(TOKEN));
    inputs.insert("projects".into(), json!(projects));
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
            body: body.as_bytes().to_vec(),
            ..Request::default()
        },
        inputs,
        now: String::new(),
    }
}

fn send(body: &str) -> Output {
    handle(&delivery(Some(TOKEN), &[], body))
}

fn send_to(projects: &[&str], body: &str) -> Output {
    handle(&delivery(Some(TOKEN), projects, body))
}

/// The single event of an accepted request.
fn one(output: Output) -> EventOut {
    assert!(output.accept, "{output:?}");
    let [event] = <[EventOut; 1]>::try_from(output.events).unwrap();
    event
}

fn rejected(output: &Output, reason: &str) {
    assert_eq!(*output, Output::reject(reason));
}

fn nothing(output: &Output) {
    assert_eq!(*output, Output::accept(Vec::new()));
}

fn parsed(body: &str) -> Value {
    serde_json::from_str(body).unwrap()
}

/// `body` with `change` made to it.
fn edited(body: &str, change: impl FnOnce(&mut Value)) -> String {
    let mut value = parsed(body);
    change(&mut value);
    value.to_string()
}

/// The to-do example as an event of `kind` that assigns someone.
fn of_kind(kind: &str) -> String {
    edited(COMPLETED, |v| {
        v["kind"] = json!(kind);
        v["details"] = json!({"added_person_ids": [1], "removed_person_ids": []});
    })
}

#[test]
fn hook_json_describes_this_hook() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}

#[test]
fn the_token_is_a_required_secret() {
    let manifest = manifest();
    let [token, projects] = <[Input; 2]>::try_from(manifest.inputs).unwrap();
    assert!(token.name == "token" && token.secret && token.required);
    assert!(projects.name == "projects" && !projects.required);
}

#[test]
fn a_request_without_the_token_is_rejected() {
    for sent in [None, Some(""), Some("wrong"), Some("t0keN")] {
        rejected(&handle(&delivery(sent, &[], MESSAGE)), NO_TOKEN);
    }
    // Before the body is read.
    rejected(&handle(&delivery(None, &[], "not json")), NO_TOKEN);
}

#[test]
fn an_empty_or_missing_token_input_takes_nothing() {
    let mut input = delivery(Some(""), &[], MESSAGE);
    input.inputs.insert("token".into(), json!(""));
    rejected(&handle(&input), NO_TOKEN);
    input.inputs.remove("token");
    rejected(&handle(&input), NO_TOKEN);
}

#[test]
fn a_body_that_is_not_an_event_is_turned_away() {
    rejected(&send("not json"), "the body is not JSON");
    assert_eq!(
        send("7"),
        Output::ignore("the body is not a Basecamp webhook event")
    );
    nothing(&send("{}"));
}

#[test]
fn the_message_example_is_a_message_created() {
    assert_eq!(
        one(send(MESSAGE)),
        EventOut {
            name: "message.created".into(),
            dedup_key: "event/9007199254741210".into(),
            payload: parsed(MESSAGE),
        }
    );
}

#[test]
fn the_delivery_example_is_a_todo_completed() {
    assert_eq!(
        one(send(COMPLETED)),
        EventOut {
            name: "todo.completed".into(),
            dedup_key: "event/1052473966".into(),
            payload: parsed(COMPLETED),
        }
    );
}

// The example has no `id`, so its event has no key.
#[test]
fn the_assignment_example_is_a_card_assigned() {
    assert_eq!(
        one(send(ASSIGNMENT)),
        EventOut {
            name: "card.assigned".into(),
            dedup_key: String::new(),
            payload: parsed(ASSIGNMENT),
        }
    );
}

#[test]
fn an_assignment_change_that_adds_no_one_writes_nothing() {
    for kind in ["todo_assignment_changed", "kanban_card_assignment_changed"] {
        for details in [
            json!({"added_person_ids": [], "removed_person_ids": [1]}),
            json!({}),
            json!(null),
        ] {
            nothing(&send(&edited(&of_kind(kind), |v| v["details"] = details)));
        }
    }
}

#[test]
fn each_kind_has_its_event_and_every_event_a_kind() {
    let kinds = [
        ("todo_created", "todo.created"),
        ("todo_title_updated", "todo.updated"),
        ("todo_content_updated", "todo.updated"),
        ("todo_completed", "todo.completed"),
        ("todo_uncompleted", "todo.reopened"),
        ("todo_assignment_changed", "todo.assigned"),
        ("todo_archived", "todo.archived"),
        ("todo_trashed", "todo.trashed"),
        ("kanban_card_created", "card.created"),
        ("kanban_card_title_updated", "card.updated"),
        ("kanban_card_content_updated", "card.updated"),
        ("kanban_card_assignment_changed", "card.assigned"),
        ("kanban_card_archived", "card.archived"),
        ("kanban_card_trashed", "card.trashed"),
        ("message_created", "message.created"),
        ("comment_created", "comment.created"),
        ("document_created", "document.created"),
        ("upload_created", "upload.created"),
        ("todolist_created", "todolist.created"),
        ("schedule_entry_created", "schedule_entry.created"),
        ("question_answer_created", "question_answer.created"),
    ];
    let mut written = Vec::new();
    for (kind, name) in kinds {
        assert_eq!(one(send(&of_kind(kind))).name, name, "{kind}");
        written.push(name);
    }
    written.dedup();
    let declared: Vec<String> = manifest().events.into_iter().map(|e| e.name).collect();
    assert_eq!(written, declared);
}

#[test]
fn other_kinds_write_nothing() {
    for kind in [
        "todo_copied",
        "todo_unarchived",
        "todo_deleted",
        "todo_subscribers_changed",
        "message_active",
        "message_content_updated",
        "kanban_step_created",
        "question_paused",
        "vault_created",
        "",
    ] {
        nothing(&send(&of_kind(kind)));
    }
}

#[test]
fn projects_are_named_by_name_or_id() {
    for projects in [
        &["The Leto Laptop"][..],
        &["the leto laptop"],
        &[" 2085958498 "],
        &["Other", "2085958498"],
    ] {
        assert_eq!(one(send_to(projects, MESSAGE)).name, "message.created");
    }
    for projects in [&["Leto"][..], &["208595849"], &[""], &["Other", " "]] {
        nothing(&send_to(projects, MESSAGE));
    }
    // A body that names no project is in none of them.
    nothing(&send_to(&["The Leto Laptop"], ASSIGNMENT));
    nothing(&send_to(&[""], ASSIGNMENT));
}

#[test]
fn a_field_of_another_type_does_not_refuse_the_body() {
    let body = edited(MESSAGE, |v| {
        v["id"] = json!("e1");
        v["details"] = json!([1]);
        v["recording"] = json!("gone");
    });
    let event = one(send(&body));
    assert_eq!(event.name, "message.created");
    assert_eq!(event.dedup_key, "event/e1");
    let body = edited(MESSAGE, |v| v["id"] = json!(null));
    assert_eq!(one(send(&body)).dedup_key, "");
    nothing(&send(&edited(MESSAGE, |v| v["kind"] = json!(5))));
}
