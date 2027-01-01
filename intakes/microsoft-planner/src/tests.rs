// Copyright 2027 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Planner connector's reference lists its triggers' fields and gives no
//! example body. The fixtures are the example responses of the Graph API
//! for the same tasks, verbatim:
//! - `task.json`: <https://learn.microsoft.com/en-us/graph/api/plannertask-get>
//! - `tasks.json`: <https://learn.microsoft.com/en-us/graph/api/plannerplan-list-tasks>
//!
//! What they lack (`completedDateTime`, and `_assignments`, the connector's
//! own list) is added by the tests, at the paths the connector's reference
//! gives: <https://learn.microsoft.com/en-us/connectors/planner/>.

use std::collections::BTreeMap;

use mesher_intake_sdk::Request;
use serde_json::json;

use super::*;

const TOKEN: &str = "t0ken";
const TASK: &str = include_str!("../fixtures/task.json");
const TASKS: &str = include_str!("../fixtures/tasks.json");
/// The plan and the id of the task in both fixtures.
const PLAN: &str = "xqQg5FS2LkCp935s-FIFm2QAFkHM";
const ID: &str = "01gzSlKkIUSUl6DF_EilrmQAKDhh";

fn parsed(body: &str) -> Value {
    serde_json::from_str(body).unwrap()
}

/// The task of `task.json` with `fields` over its own.
fn task(fields: &Value) -> Value {
    let mut task = parsed(TASK);
    let all = task.as_object_mut().unwrap();
    all.extend(fields.as_object().unwrap().clone());
    task
}

/// A delivery of `body` for the query `event`, with the token `sent`, to a
/// registration that watches `plans` (none: every one).
fn delivery(sent: Option<&str>, event: Option<&str>, body: &str, plans: &[&str]) -> HandleInput {
    let mut inputs: Map<String, Value> = [("token".to_owned(), json!(TOKEN))].into_iter().collect();
    if !plans.is_empty() {
        inputs.insert("plans".into(), json!(plans));
    }
    HandleInput {
        abi_version: 1,
        registration_id: "r1".into(),
        request: Request {
            method: "POST".into(),
            path: "/".into(),
            query: event
                .map(|event| ("event".to_owned(), vec![event.to_owned()]))
                .into_iter()
                .collect::<BTreeMap<_, _>>(),
            headers: sent
                .map(|token| ("x-hook-token".to_owned(), vec![token.to_owned()]))
                .into_iter()
                .collect(),
            body: body.as_bytes().to_vec(),
        },
        inputs,
        now: String::new(),
    }
}

/// The events of `body` for `event`, with the right token, watching all.
fn events(event: &str, body: &Value) -> Vec<EventOut> {
    let output = handle(&delivery(Some(TOKEN), Some(event), &body.to_string(), &[]));
    assert!(output.accept, "{output:?}");
    output.events
}

/// The dedup key of the one event of `body`.
fn key(event: &str, body: &Value) -> String {
    let [event] = <[EventOut; 1]>::try_from(events(event, body)).unwrap();
    event.dedup_key
}

fn rejected(output: &Output, reason: &str) {
    assert!(!output.accept);
    assert_eq!(output.reason, reason);
    assert_eq!(output.events, []);
}

#[test]
fn declares_its_inputs_and_events() {
    let manifest = manifest();
    assert_eq!(manifest.name, "microsoft-planner");
    assert!(manifest.icon.starts_with("data:image/svg+xml;base64,"));
    let inputs: Vec<_> = manifest
        .inputs
        .iter()
        .map(|i| (i.name.as_str(), i.secret, i.required))
        .collect();
    assert_eq!(inputs, [("token", true, true), ("plans", false, false)]);
    let events: Vec<_> = manifest.events.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(events, ["task.created", "task.completed", "task.assigned"]);
}

#[test]
fn hook_json_describes_this_intake() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}

#[test]
fn the_readme_gives_the_header_the_body_and_each_url() {
    let readme = include_str!("../README.md");
    assert!(readme.contains(&format!("`{TOKEN_HEADER}`")));
    assert!(readme.contains("`@triggerBody()`"));
    for (name, _) in EVENTS {
        assert!(readme.contains(&format!("&event={name}`")), "{name}");
    }
}

#[test]
fn a_task_split_on_is_one_event_with_the_body_as_sent() {
    let output = handle(&delivery(Some(TOKEN), Some("task.created"), TASK, &[]));
    assert_eq!(
        output,
        Output::accept(vec![EventOut {
            name: "task.created".into(),
            dedup_key: format!("task.created/{ID}/2015-03-25T18:36:49.2407981Z"),
            payload: parsed(TASK),
        }])
    );
}

#[test]
fn a_list_of_one_task_is_one_event_with_the_body_as_sent() {
    let output = handle(&delivery(Some(TOKEN), Some("task.created"), TASKS, &[]));
    assert_eq!(
        output,
        Output::accept(vec![EventOut {
            name: "task.created".into(),
            dedup_key: format!("task.created/{ID}/2015-03-25T18:36:49.2407981Z"),
            payload: parsed(TASKS),
        }])
    );
}

#[test]
fn a_list_of_tasks_is_one_event_each_with_the_list_cut_to_it() {
    let (first, second) = (task(&json!({"id": "a"})), task(&json!({"id": "b"})));
    let body = json!({"@odata.context": "tasks", "value": [first, {"title": "no id"}, second]});
    let events = events("task.created", &body);
    let payloads: Vec<_> = events.iter().map(|event| &event.payload).collect();
    assert_eq!(
        payloads,
        [
            &json!({"@odata.context": "tasks", "value": [first]}),
            &json!({"@odata.context": "tasks", "value": [second]}),
        ]
    );
    let keys: Vec<_> = events
        .iter()
        .map(|event| event.dedup_key.as_str())
        .collect();
    assert_eq!(
        keys,
        [
            "task.created/a/2015-03-25T18:36:49.2407981Z",
            "task.created/b/2015-03-25T18:36:49.2407981Z",
        ]
    );
}

// Only a list under `value` is the connector's list of tasks.
#[test]
fn another_value_stays_in_the_task_as_sent() {
    let body = task(&json!({"value": {"kept": true}}));
    assert_eq!(events("task.created", &body)[0].payload, body);
}

#[test]
fn an_empty_list_writes_nothing() {
    assert_eq!(events("task.created", &json!({"value": []})), []);
}

#[test]
fn a_list_writes_its_first_32_tasks_and_says_how_many_it_held() {
    for (held, written, reason) in [
        (32, 32, ""),
        (
            40,
            32,
            "the request holds 40 tasks: only the first 32 are written",
        ),
    ] {
        let tasks: Vec<_> = (0..held)
            .map(|i| task(&json!({"id": format!("t{i}")})))
            .collect();
        let body = json!({ "value": tasks }).to_string();
        let output = handle(&delivery(Some(TOKEN), Some("task.created"), &body, &[]));
        assert!(output.accept);
        assert_eq!(output.reason, reason);
        assert_eq!(output.events.len(), written);
        assert_eq!(output.events[31].payload["value"][0]["id"], "t31");
    }
}

#[test]
fn a_completed_task_is_keyed_by_when_it_was_completed() {
    let completed =
        task(&json!({"percentComplete": 100, "completedDateTime": "2015-03-26T09:00:00Z"}));
    assert_eq!(
        key("task.completed", &completed),
        format!("task.completed/{ID}/2015-03-26T09:00:00Z")
    );
}

#[test]
fn an_assigned_task_is_keyed_by_its_latest_assignment() {
    let assigned = task(&json!({"_assignments": [
        {"userId": "u1", "value": {"assignedDateTime": "2015-03-25T18:38:21.956Z"}},
        {"userId": "u2", "value": {"assignedDateTime": "2015-03-27T08:00:00Z"}},
        {"userId": "u3", "value": null},
    ]}));
    assert_eq!(
        key("task.assigned", &assigned),
        format!("task.assigned/{ID}/2015-03-27T08:00:00Z")
    );
}

// Without the time, a second completion would pass for the first.
#[test]
fn no_time_no_key() {
    assert_eq!(key("task.completed", &parsed(TASK)), "");
    assert_eq!(
        key("task.completed", &task(&json!({"completedDateTime": null}))),
        ""
    );
    assert_eq!(
        key("task.created", &json!({"id": "a", "createdDateTime": 7})),
        ""
    );
    for assignments in [json!(null), json!([]), json!([{"userId": "u1"}])] {
        assert_eq!(
            key(
                "task.assigned",
                &task(&json!({"_assignments": assignments}))
            ),
            ""
        );
    }
}

// The host refuses the whole answer when a key is over 255 bytes.
#[test]
fn a_key_too_long_is_left_out() {
    // `task.created/` + id + `/now`.
    let fits = "i".repeat(255 - 17);
    let long = |id: &str| key("task.created", &json!({"id": id, "createdDateTime": "now"}));
    assert_eq!(long(&fits).len(), 255);
    assert_eq!(long(&format!("{fits}i")), "");
}

#[test]
fn watches_some_plans_only() {
    let watching = |body: &str, plans: &[&str]| {
        let output = handle(&delivery(Some(TOKEN), Some("task.assigned"), body, plans));
        assert!(output.accept, "{output:?}");
        output.events.len()
    };
    let no_plan = task(&json!({"planId": null})).to_string();
    for body in [TASK, TASKS] {
        assert_eq!(watching(body, &["other", &format!(" {PLAN} ")]), 1);
        assert_eq!(watching(body, &["other"]), 0);
    }
    assert_eq!(watching(&no_plan, &[PLAN]), 0);
    assert_eq!(watching(&no_plan, &[]), 1);
}

#[test]
fn needs_one_of_its_events_in_the_url() {
    for event in [None, Some(""), Some("task.updated")] {
        rejected(&handle(&delivery(Some(TOKEN), event, TASK, &[])), NO_EVENT);
    }
}

#[test]
fn refuses_a_body_without_a_task() {
    for body in [
        "",
        "nope",
        "[]",
        "{}",
        r#"{"value": {}}"#,
        r#"{"id": 7}"#,
        "\"@triggerBody()\"",
    ] {
        rejected(
            &handle(&delivery(Some(TOKEN), Some("task.created"), body, &[])),
            NO_TASK,
        );
    }
}

#[test]
fn refuses_another_token_or_none_before_anything_else() {
    for sent in [None, Some(""), Some("t0ke"), Some("T0KEN"), Some("t0ken ")] {
        rejected(&handle(&delivery(sent, None, "nope", &[])), NO_TOKEN);
    }
}

#[test]
fn an_empty_or_missing_token_never_matches() {
    for sent in [None, Some("")] {
        let mut input = delivery(sent, Some("task.created"), TASK, &[]);
        input.inputs.insert("token".into(), json!(""));
        rejected(&handle(&input), NO_TOKEN);
        input.inputs.remove("token");
        rejected(&handle(&input), NO_TOKEN);
    }
}
