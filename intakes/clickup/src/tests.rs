// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The fixtures are the example payloads of ClickUp's documentation, as it
//! has them, each named by its `event`: the task and comment ones from
//! <https://developer.clickup.com/docs/webhooktaskpayloads>, the others from
//! <https://developer.clickup.com/docs/webhooklistpayloads>,
//! <https://developer.clickup.com/docs/webhookfolderpayloads>,
//! <https://developer.clickup.com/docs/webhookspacepayloads> and
//! <https://developer.clickup.com/docs/webhookgoaltargetpayloads>.
//! `taskStatusUpdated.new_task.json` came with a task created;
//! `taskUpdated.comment_posted.json` and `taskUpdated.comment_updated.json`
//! with a comment posted and edited.

use std::collections::BTreeSet;

use mesher_intake_sdk::Request;
use serde_json::{Map, json};

use super::*;

const SECRET: &str = "secret";
/// The webhook of the task, list, folder and space examples.
const WEBHOOK: &str = "7fa3ec74-69a8-4530-a251-8a13730bd204";
/// The webhook of the goal examples.
const GOALS: &str = "d5eddb2d-db2b-49e9-87d4-bc6cfbe2313b";
const GOAL: &str = "a23e5a3d-74b5-44c2-ab53-917ebe85045a";
const KEY_RESULT: &str = "47608e42-ad0e-4934-a39e-950539c77e79";
/// The history item of both the comment posted and the comment edited.
const COMMENT_ITEM: &str = "2800803631413624919";

const NOT_SIGNED: &str = "X-Signature is not the HMAC-SHA256 of the body under the secret";

macro_rules! fixture {
    ($name:literal) => {
        include_str!(concat!("../fixtures/", $name, ".json"))
    };
}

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
            headers: [("x-signature".to_owned(), vec![signature])].into(),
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
        .insert("x-signature".into(), vec![signature.into()]);
    input
}

fn send(body: &str) -> Output {
    handle(&delivery(body))
}

/// The single event of an accepted request.
fn one(output: Output) -> EventOut {
    assert!(output.accept, "{output:?}");
    let [event] = <[EventOut; 1]>::try_from(output.events).unwrap();
    event
}

fn key(body: &str) -> String {
    one(send(body)).dedup_key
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

#[test]
fn hook_json_describes_this_intake() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}

#[test]
fn the_secret_is_required_and_comes_from_clickup() {
    let [secret] = <[Input; 1]>::try_from(manifest().inputs).unwrap();
    assert!(secret.name == "secret" && secret.secret && secret.required && secret.from_provider);
}

// The key and the body are those of the Node.js example on ClickUp's "Webhook
// signature" page. It prints no signature (the header it shows is cut short),
// so this one is Python's:
// `hmac.new(b"secret", body, hashlib.sha256).hexdigest()`.
#[test]
fn takes_the_signature_of_the_documented_example() {
    let body = r#"{"webhook_id":"7689a169-a000-4985-8676-6902b96d6627","event":"taskCreated","task_id":"c0j"}"#;
    let signature = "4830bf524f6e29a3e8da953936c6f21c1fea2b9669b825d3e1be293ef3416c8c";
    assert_eq!(
        one(handle(&with_signature(body, signature))),
        EventOut {
            name: "task.created".into(),
            dedup_key: "7689a169-a000-4985-8676-6902b96d6627:c0j:task.created".into(),
            payload: parsed(body),
        }
    );
    let upper = format!(" {} ", signature.to_uppercase());
    one(handle(&with_signature(body, &upper)));
}

#[test]
fn a_request_with_a_wrong_signature_is_rejected() {
    let body = fixture!("taskCreated");
    let other = hmac_sha256_hex(b"other", body.as_bytes());
    for signature in ["", "f7bc83f430538424b13298e6aa6", &other] {
        rejected(&handle(&with_signature(body, signature)), NOT_SIGNED);
    }
    let mut input = delivery(body);
    input.request.body.push(b' ');
    rejected(&handle(&input), NOT_SIGNED);
    input.request.headers.clear();
    rejected(&handle(&input), "X-Signature is missing");
}

#[test]
fn an_empty_or_missing_secret_takes_nothing() {
    let body = fixture!("taskCreated");
    let mut input = with_signature(body, &hmac_sha256_hex(b"", body.as_bytes()));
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
        Output::ignore("the body is not a ClickUp webhook event")
    );
    nothing(&send("{}"));
    nothing(&send(r#"{"event": "somethingNew", "task_id": "1"}"#));
}

/// Each example whose key has no digest: its body, its webhook, what its key
/// has between the webhook and the event's name (empty when it has no key),
/// and its event.
const EXAMPLES: [(&str, &str, &str, &str); 27] = [
    (
        fixture!("taskCreated"),
        WEBHOOK,
        "2800763136717140857",
        "task.created",
    ),
    (
        fixture!("taskUpdated"),
        WEBHOOK,
        "2800768061568222238",
        "task.updated",
    ),
    (fixture!("taskDeleted"), WEBHOOK, "1vj37mc", "task.deleted"),
    (
        fixture!("taskStatusUpdated"),
        WEBHOOK,
        "2800787326392370170",
        "task.status_changed",
    ),
    (
        fixture!("taskPriorityUpdated"),
        WEBHOOK,
        "2800773800802162647",
        "task.priority_changed",
    ),
    (
        fixture!("taskAssigneeUpdated"),
        WEBHOOK,
        "2800789353868594308",
        "task.assigned",
    ),
    (
        fixture!("taskDueDateUpdated"),
        WEBHOOK,
        "2800792714143635886",
        "task.due_date_changed",
    ),
    (
        fixture!("taskTagUpdated"),
        WEBHOOK,
        "2800797048554170804",
        "task.labeled",
    ),
    (
        fixture!("taskMoved"),
        WEBHOOK,
        "2800800851630274181",
        "task.moved",
    ),
    (
        fixture!("taskTimeEstimateUpdated"),
        WEBHOOK,
        "2800808904123520175",
        "task.time_estimate_changed",
    ),
    (
        fixture!("taskTimeTrackedUpdated"),
        WEBHOOK,
        "2800809188061123931",
        "task.time_tracked",
    ),
    (
        fixture!("taskCommentPosted"),
        WEBHOOK,
        COMMENT_ITEM,
        "comment.created",
    ),
    (
        fixture!("listCreated"),
        WEBHOOK,
        "162641234",
        "list.created",
    ),
    (
        fixture!("listUpdated"),
        WEBHOOK,
        "8a2f82db-7718-4fdb-9493-4849e67f009d",
        "list.updated",
    ),
    (
        fixture!("listDeleted"),
        WEBHOOK,
        "162641062",
        "list.deleted",
    ),
    (
        fixture!("folderCreated"),
        WEBHOOK,
        "96772212",
        "folder.created",
    ),
    (fixture!("folderUpdated"), WEBHOOK, "", "folder.updated"),
    (
        fixture!("folderDeleted"),
        WEBHOOK,
        "96772212",
        "folder.deleted",
    ),
    (
        fixture!("spaceCreated"),
        WEBHOOK,
        "54650507",
        "space.created",
    ),
    (fixture!("spaceUpdated"), WEBHOOK, "", "space.updated"),
    (
        fixture!("spaceDeleted"),
        WEBHOOK,
        "54650507",
        "space.deleted",
    ),
    (fixture!("goalCreated"), GOALS, GOAL, "goal.created"),
    (fixture!("goalUpdated"), GOALS, "", "goal.updated"),
    (fixture!("goalDeleted"), GOALS, GOAL, "goal.deleted"),
    (
        fixture!("keyResultCreated"),
        GOALS,
        KEY_RESULT,
        "key_result.created",
    ),
    (
        fixture!("keyResultUpdated"),
        GOALS,
        "",
        "key_result.updated",
    ),
    (
        fixture!("keyResultDeleted"),
        GOALS,
        KEY_RESULT,
        "key_result.deleted",
    ),
];

#[test]
fn each_example_is_its_event_with_its_key() {
    let mut written = BTreeSet::from(["comment.updated".to_owned()]);
    for (body, webhook, id, name) in EXAMPLES {
        let dedup_key = if id.is_empty() {
            String::new()
        } else {
            format!("{webhook}:{id}:{name}")
        };
        assert_eq!(
            one(send(body)),
            EventOut {
                name: name.into(),
                dedup_key,
                payload: parsed(body),
            }
        );
        written.insert(name.to_owned());
    }
    // Together with the comment edited, below, every event of the manifest.
    let declared: BTreeSet<String> = manifest().events.into_iter().map(|e| e.name).collect();
    assert_eq!(written, declared);
}

#[test]
fn a_new_task_also_has_its_first_status() {
    let event = one(send(fixture!("taskStatusUpdated.new_task")));
    assert_eq!(event.name, "task.status_changed");
    // The history item is the one of `taskCreated`.
    assert_eq!(
        event.dedup_key,
        format!("{WEBHOOK}:2800763136717140857:task.status_changed")
    );
}

#[test]
fn a_comment_edited_has_a_key_of_its_own_for_each_text() {
    let body = fixture!("taskCommentUpdated");
    let first = one(send(body));
    assert_eq!(first.name, "comment.updated");
    assert_eq!(first.payload, parsed(body));
    let start = format!("{WEBHOOK}:{COMMENT_ITEM}:comment.updated:");
    assert!(first.dedup_key.starts_with(&start), "{}", first.dedup_key);
    assert!(first.dedup_key.len() <= 255);
    // The same delivery again, then the comment edited once more.
    assert_eq!(key(body), first.dedup_key);
    let again = edited(body, |v| {
        v["history_items"][0]["comment"]["text_content"] = json!("another text\n");
    });
    assert_ne!(key(&again), first.dedup_key);
}

#[test]
fn the_task_updated_of_a_comment_posted_and_edited_differ() {
    let posted = one(send(fixture!("taskUpdated.comment_posted")));
    let edited = one(send(fixture!("taskUpdated.comment_updated")));
    assert_eq!(posted.name, "task.updated");
    assert_eq!(edited.name, "task.updated");
    assert_ne!(posted.dedup_key, edited.dedup_key);
}

#[test]
fn an_assignee_removed_is_not_an_assignment() {
    // ClickUp documents `assignee_add` only: any other field is not one.
    let body = fixture!("taskAssigneeUpdated");
    for field in [json!("assignee_rem"), json!(null)] {
        nothing(&send(&edited(body, |v| {
            v["history_items"][0]["field"] = field;
        })));
    }
    nothing(&send(&edited(body, |v| v["history_items"] = json!([]))));
}

#[test]
fn only_a_tag_added_is_a_label() {
    let tag = |before: Value, after: Value| {
        edited(fixture!("taskTagUpdated"), |v| {
            v["history_items"][0]["before"] = before;
            v["history_items"][0]["after"] = after;
        })
    };
    let (a, b) = (json!({"name": "a"}), json!({"name": "b"}));
    assert_eq!(
        one(send(&tag(json!([a]), json!([a, b])))).name,
        "task.labeled"
    );
    nothing(&send(&tag(json!([a, b]), json!([a]))));
    nothing(&send(&tag(json!([a]), json!(null))));
    nothing(&send(&tag(json!(null), json!([{}, 7]))));
    nothing(&send(&edited(fixture!("taskTagUpdated"), |v| {
        v["history_items"][0]["field"] = json!("other");
    })));
}

#[test]
fn a_field_of_another_type_does_not_refuse_the_body() {
    let body = edited(fixture!("taskMoved"), |v| {
        v["history_items"] = json!("none");
        v["task_id"] = json!(null);
    });
    let event = one(send(&body));
    assert_eq!(event.name, "task.moved");
    assert_eq!(event.dedup_key, "");
    // An id sent as a number is still an id.
    let body = edited(fixture!("listDeleted"), |v| {
        v["list_id"] = json!(162_641_062);
    });
    assert_eq!(key(&body), key(fixture!("listDeleted")));
    // Nothing to key a deletion by.
    let body = edited(fixture!("listDeleted"), |v| v["list_id"] = json!({}));
    assert_eq!(key(&body), "");
    nothing(&send(r#"{"event": 7}"#));
}
