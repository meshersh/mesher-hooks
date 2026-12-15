// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

use mesher_hook_sdk::Request;
use serde_json::{Map, json};

use super::*;

const TOKEN: &str = "s3cret";

/// The docs' "JSON payload" example, made JSON (`tests/fixtures/README.md`).
const DOCS_PAYLOAD: &str = include_str!("../tests/fixtures/payload.json");

/// The docs' example with `trigger` set to `trigger` and the objects in
/// `drop` removed.
fn body(trigger: &Value, drop: &[&str]) -> String {
    let mut body: Value = serde_json::from_str(DOCS_PAYLOAD).unwrap();
    body["trigger"] = trigger.clone();
    for key in drop {
        body.as_object_mut().unwrap().remove(*key);
    }
    body.to_string()
}

/// The body of an error trigger `kind`, with `stateChange` `state`.
fn error_body(kind: &str, state: &str) -> String {
    body(
        &json!({"type": kind, "message": "1000th exception", "stateChange": state}),
        &["release"],
    )
}

/// A request with `body` and the query `token`, to a registration with
/// `token` that watches `projects` and `stages` (none: every one).
fn request(
    body: &str,
    sent: Option<&str>,
    token: &str,
    projects: &[&str],
    stages: &[&str],
) -> HandleInput {
    let mut inputs = Map::new();
    inputs.insert("token".into(), json!(token));
    if !projects.is_empty() {
        inputs.insert("projects".into(), json!(projects));
    }
    if !stages.is_empty() {
        inputs.insert("releaseStages".into(), json!(stages));
    }
    let mut query = std::collections::BTreeMap::new();
    query.insert("mesher_hook_token".to_owned(), vec!["not-read".to_owned()]);
    if let Some(sent) = sent {
        query.insert("token".to_owned(), vec![sent.to_owned()]);
    }
    HandleInput {
        abi_version: 1,
        registration_id: "r1".into(),
        request: Request {
            method: "POST".into(),
            path: "/".into(),
            query,
            headers: std::collections::BTreeMap::new(),
            body: body.as_bytes().to_vec(),
        },
        inputs,
        now: "2026-12-09T20:30:00Z".into(),
    }
}

/// `body` delivered with the right token to a registration watching all.
fn delivered(body: &str) -> Output {
    handle(&request(body, Some(TOKEN), TOKEN, &[], &[]))
}

/// The events of an accepted request, each declared by the manifest.
fn events(output: Output) -> Vec<EventOut> {
    assert!(output.accept, "{output:?}");
    assert_eq!(output.reason, "");
    for event in &output.events {
        assert!(
            manifest().events.iter().any(|e| e.name == event.name),
            "{} is not in the manifest",
            event.name
        );
    }
    output.events
}

/// The single event of an accepted request.
fn one(output: Output) -> EventOut {
    let [event] = <[EventOut; 1]>::try_from(events(output)).unwrap();
    event
}

fn none(output: Output) {
    assert_eq!(events(output), []);
}

fn rejected(output: &Output, reason: &str) {
    assert!(!output.accept);
    assert_eq!(output.reason, reason);
    assert_eq!(output.events, []);
}

const ERROR_TITLE: &str = "NoMethodError: Unable to connect to database.";

#[test]
fn declares_its_inputs_and_events() {
    let manifest = manifest();
    assert_eq!(manifest.name, "bugsnag");
    assert!(manifest.icon.starts_with("data:image/svg+xml;base64,"));
    let inputs: Vec<_> = manifest
        .inputs
        .iter()
        .map(|i| (i.name.as_str(), i.secret, i.required))
        .collect();
    assert_eq!(
        inputs,
        [
            ("token", true, true),
            ("projects", false, false),
            ("releaseStages", false, false)
        ]
    );
    let events: Vec<_> = manifest.events.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(
        events,
        [
            "issue.created",
            "issue.unresolved",
            "issue.regressed",
            "issue.resolved",
            "issue.archived",
            "issue.spiking",
            "issue.milestone",
            "comment.created",
            "project.spiking",
            "release.created",
        ]
    );
}

#[test]
fn hook_json_describes_this_hook() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}

#[test]
fn the_docs_example_every_time_an_error_occurs_writes_nothing() {
    none(delivered(DOCS_PAYLOAD));
}

#[test]
fn a_new_error_is_a_created_issue() {
    let body = error_body("firstException", "");
    let event = one(delivered(&body));
    assert_eq!(
        event,
        EventOut {
            name: "issue.created".into(),
            dedup_key: "firstException/56b9ca7f17025f8756f69054/staging/issue.created".into(),
            subject: mesher_hook_sdk::subject(&format!("New BugSnag error: {ERROR_TITLE}")),
            payload: serde_json::from_str(&body).unwrap(),
            faq: Vec::new(),
        }
    );
}

#[test]
fn an_error_reopened_automatically_is_unresolved_and_regressed() {
    let body = error_body("reopened", "");
    let events = events(delivered(&body));
    let names: Vec<_> = events.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["issue.unresolved", "issue.regressed"]);
    // Each carries the whole notification.
    let sent: Value = serde_json::from_str(&body).unwrap();
    for event in &events {
        assert_eq!(event.payload, sent);
        assert_eq!(
            event.subject,
            mesher_hook_sdk::subject(&format!(
                "BugSnag error reopened automatically: {ERROR_TITLE}"
            ))
        );
        assert_eq!(event.faq, []);
    }
    assert_eq!(
        events[0].dedup_key,
        "reopened/56b9ca7f17025f8756f69054/56b9ca7f17025f8756f69054/issue.unresolved"
    );
    assert_ne!(events[0].dedup_key, events[1].dedup_key);
}

#[test]
fn a_collaborators_state_change_is_its_event() {
    for (state, name, what) in [
        ("fixed", "issue.resolved", "BugSnag error marked fixed"),
        ("reopened", "issue.unresolved", "BugSnag error reopened"),
        ("snoozed", "issue.archived", "BugSnag error snoozed"),
        ("ignored", "issue.archived", "BugSnag error ignored"),
    ] {
        let body = error_body("errorStateManualChange", state);
        let event = one(delivered(&body));
        // No key: the same change may come again (fixed, reopened, fixed).
        assert_eq!(
            event,
            EventOut {
                name: name.into(),
                dedup_key: String::new(),
                subject: mesher_hook_sdk::subject(&format!("{what}: {ERROR_TITLE}")),
                payload: serde_json::from_str(&body).unwrap(),
                faq: Vec::new(),
            }
        );
    }
    // A snooze cancelled, an error unignored: the docs don't say what the
    // error is then.
    for state in ["snoozeCancelled", "unignored", ""] {
        none(delivered(&error_body("errorStateManualChange", state)));
    }
}

#[test]
fn frequent_errors_milestones_and_comments() {
    let event = one(delivered(&error_body("errorEventFrequency", "")));
    assert_eq!(event.name, "issue.spiking");
    assert_eq!(
        event.subject,
        mesher_hook_sdk::subject(&format!(
            "BugSnag error occurring frequently: {ERROR_TITLE}"
        ))
    );
    assert_eq!(
        event.dedup_key,
        "errorEventFrequency/56b9ca7f17025f8756f69054/56b9ca7f17025f8756f69054/issue.spiking"
    );
    let event = one(delivered(&error_body("powerTen", "")));
    assert_eq!(event.name, "issue.milestone");
    assert_eq!(
        event.subject,
        mesher_hook_sdk::subject(&format!("BugSnag error milestone: {ERROR_TITLE}"))
    );
    let body = error_body("comment", "");
    let event = one(delivered(&body));
    // Its text is not documented, so two comments look alike: no key.
    assert_eq!(
        event,
        EventOut {
            name: "comment.created".into(),
            dedup_key: String::new(),
            subject: mesher_hook_sdk::subject(&format!("New BugSnag comment: {ERROR_TITLE}")),
            payload: serde_json::from_str(&body).unwrap(),
            faq: Vec::new(),
        }
    );
}

#[test]
fn names_an_error_by_its_class_or_message() {
    let titled = |class: Value, message: Value| {
        let mut body: Value = serde_json::from_str(&error_body("firstException", "")).unwrap();
        body["error"]["exceptionClass"] = class;
        body["error"]["message"] = message;
        one(delivered(&body.to_string())).subject
    };
    assert_eq!(
        titled(json!("Boom"), json!(null)),
        "New BugSnag error: Boom"
    );
    assert_eq!(
        titled(json!(null), json!("It broke")),
        "New BugSnag error: It broke"
    );
}

#[test]
fn a_project_spike() {
    let sent = body(
        &json!({"type": "projectSpiking", "message": "Spike", "rate": 5000}),
        &["error", "release", "user", "comment"],
    );
    let event = one(delivered(&sent));
    assert_eq!(
        event,
        EventOut {
            name: "project.spiking".into(),
            dedup_key: String::new(),
            subject: "BugSnag project My Test Project is spiking".into(),
            payload: serde_json::from_str(&sent).unwrap(),
            faq: Vec::new(),
        }
    );
    // A spike names no release stage: it passes that filter.
    one(handle(&request(
        &body(&json!({"type": "projectSpiking"}), &["error", "release"]),
        Some(TOKEN),
        TOKEN,
        &[],
        &["production"],
    )));
}

#[test]
fn a_new_release() {
    let sent = body(
        &json!({"type": "release", "message": "New release"}),
        &["error", "user", "comment"],
    );
    let event = one(delivered(&sent));
    assert_eq!(
        event,
        EventOut {
            name: "release.created".into(),
            dedup_key: "release/5a8ef30ed1befa487890a0fc/release.created".into(),
            subject: "BugSnag release 1.2.3 to staging".into(),
            payload: serde_json::from_str(&sent).unwrap(),
            faq: Vec::new(),
        }
    );
    let event = one(delivered(
        &json!({"trigger": {"type": "release"}, "release": {"id": "r", "version": "2"}})
            .to_string(),
    ));
    assert_eq!(event.subject, "BugSnag release 2");
}

#[test]
fn watches_some_projects_and_release_stages_only() {
    let watching = |projects: &[&str], stages: &[&str]| {
        handle(&request(
            &error_body("firstException", ""),
            Some(TOKEN),
            TOKEN,
            projects,
            stages,
        ))
    };
    one(watching(&["My Test Project"], &[]));
    one(watching(&["56b9ca7f17025f8756f69054"], &["staging"]));
    none(watching(&["Other"], &[]));
    none(watching(&[], &["production"]));
    let release = body(&json!({"type": "release"}), &["error"]);
    none(handle(&request(
        &release,
        Some(TOKEN),
        TOKEN,
        &[],
        &["production"],
    )));
    // A release is watched by its own stage, whatever an error beside it
    // says; an error by the error's.
    let mut both: Value = serde_json::from_str(&body(&json!({"type": "release"}), &[])).unwrap();
    both["release"]["releaseStage"] = json!("production");
    one(handle(&request(
        &both.to_string(),
        Some(TOKEN),
        TOKEN,
        &[],
        &["production"],
    )));
    // An error that names no stage is not one of the stages watched.
    let mut stageless: Value = serde_json::from_str(&error_body("firstException", "")).unwrap();
    stageless["error"]["app"]
        .as_object_mut()
        .unwrap()
        .remove("releaseStage");
    none(handle(&request(
        &stageless.to_string(),
        Some(TOKEN),
        TOKEN,
        &[],
        &["staging"],
    )));
}

#[test]
fn writes_nothing_for_other_bodies() {
    for body in [
        json!({"trigger": {"type": "projectSamplingStarted"}}),
        json!({"trigger": {"type": "projectApproachingRateLimit"}}),
        json!({"trigger": {"type": "firstException"}}),
        json!({"trigger": {"type": "firstException"}, "error": "e"}),
        json!({"trigger": {"type": "release"}, "release": []}),
        json!({"project": {"name": "x"}}),
        json!([]),
    ] {
        none(delivered(&body.to_string()));
    }
}

#[test]
fn refuses_a_body_that_is_not_json() {
    rejected(&delivered("not json"), NOT_JSON);
}

#[test]
fn refuses_another_token_or_none() {
    for (sent, token) in [
        (Some("s3cre"), TOKEN),
        (Some(""), TOKEN),
        (None, TOKEN),
        // An empty token never matches.
        (Some(""), ""),
        (None, ""),
    ] {
        rejected(
            &handle(&request(DOCS_PAYLOAD, sent, token, &[], &[])),
            NO_TOKEN,
        );
    }
    let mut input = request(DOCS_PAYLOAD, Some(TOKEN), TOKEN, &[], &[]);
    input.inputs.remove("token");
    rejected(&handle(&input), NO_TOKEN);
}
