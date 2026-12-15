// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The fixtures are the sample payloads of
//! <https://learn.microsoft.com/en-us/azure/devops/service-hooks/events?view=azure-devops>,
//! unchanged: Build completed (its code block holds two samples, a short one
//! as `build.complete.minimal.json` and the full one), Run stage state
//! changed, Pull request created, Pull request commented on, Work item
//! created and Work item updated. The Basic credentials vector is
//! `printf 'fabrikam:s3cret' | base64`.

use mesher_hook_sdk::{MAX_SUBJECT_LENGTH, Request};
use serde_json::{Map, json};

use super::*;

const USER: &str = "fabrikam";
const PASSWORD: &str = "s3cret";
/// `fabrikam:s3cret`, by base64(1).
const BASIC: &str = "Basic ZmFicmlrYW06czNjcmV0";

const BUILD: &str = include_str!("../fixtures/build.complete.json");
const BUILD_MINIMAL: &str = include_str!("../fixtures/build.complete.minimal.json");
const STAGE: &str = include_str!("../fixtures/stage-state-changed.json");
const PR: &str = include_str!("../fixtures/git.pullrequest.created.json");
const COMMENT: &str = include_str!("../fixtures/git-pullrequest-comment.json");
const WORK_ITEM: &str = include_str!("../fixtures/workitem.created.json");
const WORK_ITEM_UPDATED: &str = include_str!("../fixtures/workitem.updated.json");

/// A delivery of `body` with `authorization`, to a registration with
/// [`USER`], `password` and `inputs`.
fn request(
    body: &str,
    authorization: Option<&str>,
    password: &str,
    inputs: &[(&str, Value)],
) -> HandleInput {
    let mut all = Map::new();
    all.insert("username".into(), json!(USER));
    all.insert("password".into(), json!(password));
    for (name, value) in inputs {
        all.insert((*name).into(), value.clone());
    }
    let headers = authorization
        .map(|value| ("authorization".to_owned(), vec![value.to_owned()]))
        .into_iter()
        .collect();
    HandleInput {
        abi_version: 1,
        registration_id: "r1".into(),
        request: Request {
            method: "POST".into(),
            path: "/".into(),
            headers,
            body: body.as_bytes().to_vec(),
            ..Request::default()
        },
        inputs: all,
        now: "2024-12-02T12:21:14Z".into(),
    }
}

/// An authenticated delivery of `body`.
fn delivery(body: &str, inputs: &[(&str, Value)]) -> HandleInput {
    request(body, Some(BASIC), PASSWORD, inputs)
}

/// `fixture` after `change`.
fn edit(fixture: &str, change: impl FnOnce(&mut Value)) -> String {
    let mut value: Value = serde_json::from_str(fixture).unwrap();
    change(&mut value);
    value.to_string()
}

/// The single event of an accepted request, one the manifest declares.
fn one(output: Output) -> EventOut {
    assert!(
        output.accept && output.events.len() == 1,
        "{output:?}: want one event"
    );
    let event = output.events.into_iter().next().unwrap();
    assert!(
        manifest().events.iter().any(|e| e.name == event.name),
        "{} is not in the manifest",
        event.name
    );
    assert!(!event.subject.is_empty() && event.subject.chars().count() <= MAX_SUBJECT_LENGTH);
    assert!(!event.dedup_key.is_empty() && event.dedup_key.len() <= 255);
    event
}

fn none(output: &Output) {
    assert!(
        output.accept && output.events.is_empty(),
        "{output:?}: want accepted with no event"
    );
}

fn rejected(output: &Output, reason: &str) {
    assert!(!output.accept, "{output:?}: want rejected");
    assert_eq!(output.reason, reason);
}

/// `body` parsed, as the payload of an event.
fn sent(body: &str) -> Value {
    serde_json::from_str(body).unwrap()
}

#[test]
fn hook_json_describes_this_hook() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}

#[test]
fn manifest_takes_basic_credentials() {
    let manifest = manifest();
    assert_eq!(manifest.name, "azure-devops");
    let (username, password) = (&manifest.inputs[0], &manifest.inputs[1]);
    assert_eq!(
        (username.name.as_str(), password.name.as_str()),
        ("username", "password")
    );
    assert!(username.required && !username.secret);
    assert!(password.required && password.secret);
}

#[test]
fn takes_the_basic_credentials() {
    one(handle(&delivery(BUILD, &[])));
    // The scheme in any case, spaces around the credentials.
    one(handle(&request(
        BUILD,
        Some("basic  ZmFicmlrYW06czNjcmV0 "),
        PASSWORD,
        &[],
    )));
    // The password is everything after the first colon.
    let input = request(BUILD, Some("Basic dXNlcjpwYTpzcw=="), "pa:ss", &[]);
    rejected(
        &handle(&input),
        "the Basic credentials are not the hook's username and password",
    );
}

#[test]
fn rejects_missing_or_wrong_credentials() {
    for (authorization, password, reason) in [
        (Some(BASIC), "", "no password is set"),
        (None, PASSWORD, "Authorization is missing"),
        (
            Some("Bearer ZmFicmlrYW06czNjcmV0"),
            PASSWORD,
            "Authorization is not Basic",
        ),
        (
            Some("Basic"),
            PASSWORD,
            "the Basic credentials have no colon",
        ),
        (
            Some("Basic %%%"),
            PASSWORD,
            "the Basic credentials are not base64",
        ),
        (
            Some("Basic ZmFicmlrYW0="),
            PASSWORD,
            "the Basic credentials have no colon",
        ),
        (
            Some(BASIC),
            "other",
            "the Basic credentials are not the hook's username and password",
        ),
        (
            // `other:s3cret`: the right password, another user.
            Some("Basic b3RoZXI6czNjcmV0"),
            PASSWORD,
            "the Basic credentials are not the hook's username and password",
        ),
    ] {
        rejected(
            &handle(&request(BUILD, authorization, password, &[])),
            reason,
        );
    }
}

#[test]
fn a_body_not_json_or_of_another_shape() {
    rejected(
        &handle(&delivery("eventType=build.complete", &[])),
        "the body is not JSON",
    );
    for body in [
        r#""text""#,
        r#"{"eventType": 1}"#,
        r#"{"eventType": "build.complete", "resource": {"id": "one"}}"#,
        r#"{"eventType": "ms.vss-pipelines.stage-state-changed-event", "resource": {"stage": 1}}"#,
        r#"{"eventType": "git.pullrequest.created", "resource": {"title": 1}}"#,
        r#"{"eventType": "ms.vss-code.git-pullrequest-comment-event", "resource": {"comment": 1}}"#,
        r#"{"eventType": "workitem.created", "resource": {"fields": []}}"#,
    ] {
        let output = handle(&delivery(body, &[]));
        assert!(
            output.accept && output.events.is_empty(),
            "{body}: {output:?}"
        );
        assert_eq!(output.reason, NOT_AN_EVENT, "{body}");
    }
}

// The payload is the event exactly as Azure DevOps sent it.
#[test]
fn a_build_that_succeeded() {
    let event = one(handle(&delivery(BUILD, &[])));
    assert_eq!(
        event,
        EventOut {
            name: "build.succeeded".into(),
            dedup_key: "build/2727068/succeeded".into(),
            subject: "Azure DevOps MainRepo (1) 20241202.1 succeeded".into(),
            payload: sent(BUILD),
            faq: Vec::new(),
        }
    );
}

#[test]
fn a_build_that_failed_or_partially_succeeded() {
    for (result, name, verb) in [
        ("failed", "build.failed", "failed"),
        (
            "partiallySucceeded",
            "build.partially_succeeded",
            "partially succeeded",
        ),
    ] {
        let body = edit(BUILD, |v| v["resource"]["result"] = json!(result));
        let event = one(handle(&delivery(&body, &[])));
        assert_eq!(event.name, name);
        assert_eq!(
            event.subject,
            format!("Azure DevOps MainRepo (1) 20241202.1 {verb}")
        );
        assert_eq!(event.dedup_key, format!("build/2727068/{result}"));
    }
    for result in ["canceled", "none", ""] {
        let body = edit(BUILD, |v| v["resource"]["result"] = json!(result));
        none(&handle(&delivery(&body, &[])));
    }
}

#[test]
fn a_minimal_build() {
    // Resource details to send: the short sample, no repository.
    let event = one(handle(&delivery(BUILD_MINIMAL, &[])));
    assert_eq!(event.name, "build.succeeded");
    assert_eq!(
        event.subject,
        "Azure DevOps FabrikamFiber CI 20241202.1 succeeded"
    );
    assert_eq!(event.payload, sent(BUILD_MINIMAL));
    // No repository: the repository filter does not narrow it.
    one(handle(&delivery(
        BUILD_MINIMAL,
        &[("repositories", json!(["other"]))],
    )));
}

#[test]
fn projects_and_repositories_narrow_builds_and_pull_requests() {
    for body in [BUILD, PR, COMMENT] {
        let take = [
            ("projects", json!(["other", "fabrikam*"])),
            ("repositories", json!(["MAINREPO", "fabrikam"])),
        ];
        one(handle(&delivery(body, &take)));
        none(&handle(&delivery(body, &[("projects", json!(["other"]))])));
        none(&handle(&delivery(
            body,
            &[("repositories", json!(["other"]))],
        )));
    }
}

#[test]
fn a_stage_that_failed() {
    let body = edit(STAGE, |v| {
        v["resource"]["stage"]["result"] = json!("failed");
    });
    // Stage events name no project or repository: not narrowed.
    let filters = [
        ("projects", json!(["other"])),
        ("repositories", json!(["other"])),
    ];
    let event = one(handle(&delivery(&body, &filters)));
    assert_eq!(
        event,
        EventOut {
            name: "stage.failed".into(),
            dedup_key: "stage/2/c2c2c2c2-dddd-eeee-ffff-a3a3a3a3a3a3/failed".into(),
            subject: "Azure DevOps TEST-CI run 2: stage __default failed".into(),
            payload: sent(&body),
            faq: Vec::new(),
        }
    );
    let named = edit(&body, |v| {
        v["resource"]["stage"]["displayName"] = json!("Deploy");
    });
    assert_eq!(
        one(handle(&delivery(&named, &[]))).subject,
        "Azure DevOps TEST-CI run 2: stage Deploy failed"
    );
}

#[test]
fn other_stages_fire_nothing() {
    none(&handle(&delivery(STAGE, &[])));
    let running = edit(STAGE, |v| {
        v["resource"]["stage"]["state"] = json!("running");
        v["resource"]["stage"]["result"] = json!("failed");
    });
    none(&handle(&delivery(&running, &[])));
}

#[test]
fn a_pull_request_created() {
    let event = one(handle(&delivery(PR, &[])));
    assert_eq!(
        event,
        EventOut {
            name: "pr.created".into(),
            dedup_key: "pr/b1b1b1b1-cccc-dddd-eeee-f2f2f2f2f2f2/1/created".into(),
            subject: "Azure DevOps Fabrikam PR 1 created: my first pull request".into(),
            payload: sent(PR),
            faq: Vec::new(),
        }
    );
}

#[test]
fn a_pull_request_comment() {
    let event = one(handle(&delivery(COMMENT, &[])));
    assert_eq!(
        event,
        EventOut {
            name: "pr.commented".into(),
            dedup_key:
                "pr/c2c2c2c2-dddd-eeee-ffff-a3a3a3a3a3a3/1/comment/2/2024-06-17T16:58:33.123889Z"
                    .into(),
            subject: "Azure DevOps Fabrikam PR 1 comment: my first pull request".into(),
            payload: sent(COMMENT),
            faq: Vec::new(),
        }
    );
    // An edit has a key of its own.
    let edited = edit(COMMENT, |v| {
        v["resource"]["comment"]["lastContentUpdatedDate"] = json!("2024-06-18T11:22:33.456789Z");
    });
    assert_eq!(
        one(handle(&delivery(&edited, &[]))).dedup_key,
        "pr/c2c2c2c2-dddd-eeee-ffff-a3a3a3a3a3a3/1/comment/2/2024-06-18T11:22:33.456789Z"
    );
    let system = edit(COMMENT, |v| {
        v["resource"]["comment"]["commentType"] = json!("system");
    });
    none(&handle(&delivery(&system, &[])));
}

#[test]
fn a_work_item_created() {
    let event = one(handle(&delivery(
        WORK_ITEM,
        &[("repositories", json!(["other"]))],
    )));
    assert_eq!(
        event,
        EventOut {
            name: "workitem.created".into(),
            dedup_key: "workitem/5/created".into(),
            subject: "Azure DevOps Bug 5: Some great new idea!".into(),
            payload: sent(WORK_ITEM),
            faq: Vec::new(),
        }
    );
    none(&handle(&delivery(
        WORK_ITEM,
        &[("projects", json!(["other"]))],
    )));
}

#[test]
fn work_item_fields_as_text() {
    let body = edit(WORK_ITEM, |v| {
        let fields = &mut v["resource"]["fields"];
        fields["System.WorkItemType"] = json!(2);
        fields["System.Title"] = json!({"text": "not text"});
    });
    assert_eq!(
        one(handle(&delivery(&body, &[]))).subject,
        "Azure DevOps 2 5:"
    );
}

#[test]
fn other_events_fire_nothing() {
    // Work item updates: the documented sample says nothing of what changed.
    none(&handle(&delivery(WORK_ITEM_UPDATED, &[])));
    let other = edit(PR, |v| v["eventType"] = json!("git.pullrequest.updated"));
    none(&handle(&delivery(&other, &[])));
}
