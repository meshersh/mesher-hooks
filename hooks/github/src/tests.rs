// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Go hook's tests (agentrq/agentrq `wasm-hooks/github/main_test.go`),
//! case for case, then the tests of the events added in 1.5.0.
//!
//! GitHub's docs show no example payload for those events, only their
//! schema (<https://docs.github.com/en/webhooks/webhook-events-and-payloads>,
//! generated from `x-webhooks` in GitHub's `OpenAPI` description,
//! <https://github.com/github/rest-api-description>). So each fixture in
//! `fixtures/` is built from that schema by `fixtures/generate.py`: every
//! required property, valued by the schema's own `example` where it has
//! one; `fixtures/spec.json` names the webhook and sets the values the tests
//! read.

use mesher_hook_sdk::{MAX_SUBJECT_LENGTH, Request, hmac_sha256_hex};
use serde_json::{Map, json};

use super::*;

const SECRET: &str = "s3cret";

/// A signed delivery of the GitHub event `kind`, watching `branches` when
/// some are given.
fn delivery(kind: &str, body: &str, branches: &[&str]) -> HandleInput {
    let signature = format!(
        "sha256={}",
        hmac_sha256_hex(SECRET.as_bytes(), body.as_bytes())
    );
    let mut inputs = Map::new();
    inputs.insert("webhookSecret".into(), json!(SECRET));
    if !branches.is_empty() {
        inputs.insert("branches".into(), json!(branches));
    }
    HandleInput {
        abi_version: 1,
        registration_id: "r1".into(),
        request: Request {
            method: "POST".into(),
            path: "/".into(),
            headers: [
                ("x-github-event", kind),
                ("x-github-delivery", "d-1"),
                ("x-hub-signature-256", signature.as_str()),
            ]
            .into_iter()
            .map(|(name, value)| (name.to_owned(), vec![value.to_owned()]))
            .collect(),
            body: body.as_bytes().to_vec(),
            ..Request::default()
        },
        inputs,
        now: String::new(),
    }
}

/// The single event of an accepted request, which the manifest declares.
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
    event
}

fn none(output: &Output) {
    assert!(
        output.accept && output.events.is_empty(),
        "{output:?}: want accepted with no event"
    );
}

/// `body` parsed, as the payload of an event.
fn sent(body: &str) -> Value {
    serde_json::from_str(body).unwrap()
}

/// The event `name` with the subject `subject` and `body` as its payload,
/// keyed by the delivery.
fn event(name: &str, subject: &str, body: &str) -> EventOut {
    EventOut {
        name: name.into(),
        dedup_key: "d-1".into(),
        subject: subject.into(),
        payload: sent(body),
        faq: Vec::new(),
    }
}

fn workflow_run(branch: &str, conclusion: &str) -> String {
    format!(
        r#"{{"action":"completed","repository":{{"full_name":"agentrq/agentrq"}},"workflow_run":{{"name":"test","head_branch":"{branch}","head_sha":"5c9201cf0000","conclusion":"{conclusion}","html_url":"https://github.com/agentrq/agentrq/actions/runs/1","head_commit":{{"message":"fix: it\nbody","author":{{"name":"Ada"}}}}}}}}"#
    )
}

#[test]
fn the_manifest_is_agentrqs() {
    let manifest = manifest();
    assert_eq!(
        (manifest.name.as_str(), manifest.version.as_str()),
        ("github", "2.0.0")
    );
    assert!(manifest.icon.starts_with("data:image/svg+xml;base64,"));
    let secret = &manifest.inputs[0];
    assert!(secret.secret && secret.required && !secret.from_provider);
    let names: Vec<&str> = manifest.inputs.iter().map(|i| i.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "webhookSecret",
            "branches",
            "repositories",
            "labels",
            "authors"
        ]
    );
    assert_eq!(manifest.inputs[1].placeholder, "main, release/*");
    assert_eq!(manifest.events.len(), 21);
}

#[test]
fn the_signature_is_checked() {
    let mut input = delivery("ping", "{}", &[]);
    input.request.body = br#"{"changed":true}"#.to_vec();
    assert!(
        !handle(&input).accept,
        "a body that does not match its signature"
    );
    let mut input = delivery("ping", "{}", &[]);
    input
        .request
        .headers
        .insert("x-hub-signature-256".into(), vec!["sha1=abc".into()]);
    assert!(!handle(&input).accept, "a signature without sha256=");
    let mut input = delivery("ping", "{}", &[]);
    input.inputs.insert("webhookSecret".into(), json!("other"));
    assert!(!handle(&input).accept, "another secret");
    let mut input = delivery("ping", "{}", &[]);
    input.inputs.remove("webhookSecret");
    input.request.headers.insert(
        "x-hub-signature-256".into(),
        vec![format!("sha256={}", hmac_sha256_hex(b"", b"{}"))],
    );
    assert!(!handle(&input).accept, "no secret");
    let output = handle(&delivery("ping", "not json", &[]));
    assert_eq!(output, Output::reject("the body is not JSON"));
    none(&handle(&delivery(
        "ping",
        r#"{"zen":"Keep it simple."}"#,
        &[],
    )));
}

#[test]
fn workflow_runs() {
    // The payload is the delivery exactly as GitHub sent it.
    let body = workflow_run("main", "failure");
    assert_eq!(
        one(handle(&delivery("workflow_run", &body, &[]))),
        event("ci.failed", "CI failed on main: test", &body)
    );

    let event = one(handle(&delivery(
        "workflow_run",
        &workflow_run("main", "timed_out"),
        &[],
    )));
    assert_eq!(event.name, "ci.failed");
    assert_eq!(event.subject, "CI timed out on main: test");
    let event = one(handle(&delivery(
        "workflow_run",
        &workflow_run("main", "success"),
        &[],
    )));
    assert_eq!(event.name, "ci.succeeded");
    none(&handle(&delivery(
        "workflow_run",
        &workflow_run("main", "cancelled"),
        &[],
    )));
    let requested = workflow_run("main", "failure").replacen("completed", "requested", 1);
    none(&handle(&delivery("workflow_run", &requested, &[])));
    none(&handle(&delivery(
        "workflow_run",
        r#"{"action":"completed"}"#,
        &[],
    )));
}

#[test]
fn branches_filter() {
    let failed = |branch: &str, globs: &[&str]| {
        handle(&delivery(
            "workflow_run",
            &workflow_run(branch, "failure"),
            globs,
        ))
    };
    one(failed("release/1.2", &["main", "release/*"]));
    none(&failed("feature/x", &["main", "release/*"]));
    one(failed("anything", &[]));
}

#[test]
fn repositories_filter() {
    let failed = |repos: &[&str]| {
        let mut input = delivery("workflow_run", &workflow_run("main", "failure"), &[]);
        if !repos.is_empty() {
            input.inputs.insert("repositories".into(), json!(repos));
        }
        handle(&input)
    };
    one(failed(&[]));
    one(failed(&["agentrq/agentrq"]));
    one(failed(&["other/x", "AgentRQ/*"]));
    none(&failed(&["agentrq/agentrq-landing", "other/*"]));
}

fn pull_request(action: &str, extra: &str) -> String {
    format!(
        r#"{{"action":"{action}","repository":{{"full_name":"o/r"}},"pull_request":{{"number":7,"title":"Add hooks","html_url":"https://github.com/o/r/pull/7","user":{{"login":"ada"}},"base":{{"ref":"main"}},"head":{{"ref":"feat/hooks"}}}}{extra}}}"#
    )
}

#[test]
fn pull_requests() {
    let body = pull_request("opened", "");
    assert_eq!(
        one(handle(&delivery("pull_request", &body, &[]))),
        event("pr.opened", "GH P#7: Add hooks", &body)
    );

    let reviewer = r#","requested_reviewer":{"login":"bob"}"#;
    let body = pull_request("review_requested", reviewer);
    assert_eq!(
        one(handle(&delivery("pull_request", &body, &[]))),
        event("pr.review_requested", "GH P#7: Add hooks", &body)
    );

    let long = pull_request("opened", "").replacen("Add hooks", &"x".repeat(100), 1);
    let subject = one(handle(&delivery("pull_request", &long, &[]))).subject;
    assert!(
        subject.starts_with("GH P#7: xxx") && subject.ends_with('…'),
        "{subject}"
    );
    assert_eq!(subject.chars().count(), MAX_SUBJECT_LENGTH);

    none(&handle(&delivery(
        "pull_request",
        &pull_request("edited", ""),
        &[],
    )));
    none(&handle(&delivery(
        "pull_request",
        &pull_request("opened", ""),
        &["release/*"],
    )));
    none(&handle(&delivery(
        "pull_request",
        r#"{"action":"opened"}"#,
        &[],
    )));
}

#[test]
fn pull_request_labels() {
    let body = |label: &str, author: &str| {
        format!(
            r#"{{"action":"labeled","label":{{"name":"{label}"}},"repository":{{"full_name":"o/r"}},"pull_request":{{"number":7,"title":"Add hooks","html_url":"https://github.com/o/r/pull/7","user":{{"login":"{author}"}},"base":{{"ref":"main"}},"head":{{"ref":"feat/hooks"}}}}}}"#
        )
    };
    let labeled =
        |label: &str, author: &str, labels: &[&str], authors: &[&str], branches: &[&str]| {
            let mut input = delivery("pull_request", &body(label, author), branches);
            if !labels.is_empty() {
                input.inputs.insert("labels".into(), json!(labels));
            }
            if !authors.is_empty() {
                input.inputs.insert("authors".into(), json!(authors));
            }
            handle(&input)
        };
    assert_eq!(
        one(labeled(
            "code-review",
            "mustafaturan",
            &["code-review"],
            &["mustafaturan"],
            &[],
        )),
        event(
            "pr.labeled",
            "GH P#7: Add hooks",
            &body("code-review", "mustafaturan")
        )
    );
    one(labeled(
        "Code-Review",
        "MustafaTuran",
        &["bug", "code-review"],
        &["ada", "mustafaturan"],
        &[],
    ));
    one(labeled("anything", "anyone", &[], &[], &[]));
    none(&labeled("bug", "mustafaturan", &["code-review"], &[], &[]));
    none(&labeled("code-review", "ada", &[], &["mustafaturan"], &[]));
    none(&labeled(
        "code-review",
        "mustafaturan",
        &[],
        &[],
        &["release/*"],
    ));
    let unlabeled = body("code-review", "ada").replacen("labeled", "unlabeled", 1);
    none(&handle(&delivery("pull_request", &unlabeled, &[])));
    none(&handle(&delivery(
        "pull_request",
        r#"{"action":"labeled"}"#,
        &[],
    )));
}

#[test]
fn issues_and_releases() {
    let body = r#"{"action":"opened","repository":{"full_name":"o/r"},"issue":{"number":3,"title":"Bug","html_url":"https://github.com/o/r/issues/3","user":{"login":"ada"}}}"#;
    assert_eq!(
        one(handle(&delivery("issues", body, &[]))),
        event("issue.opened", "GH I#3: Bug", body)
    );

    let body = r#"{"action":"published","repository":{"full_name":"o/r"},"release":{"tag_name":"v1.0.0","name":"One","html_url":"https://github.com/o/r/releases/tag/v1.0.0"}}"#;
    assert_eq!(
        one(handle(&delivery("release", body, &[]))),
        event("release.published", "GitHub release v1.0.0", body)
    );

    none(&handle(&delivery(
        "issues",
        r#"{"action":"edited","issue":{"number":3}}"#,
        &[],
    )));
    none(&handle(&delivery("issues", r#"{"action":"opened"}"#, &[])));
    none(&handle(&delivery(
        "release",
        r#"{"action":"published"}"#,
        &[],
    )));
}

#[test]
fn pushes() {
    let push = |r#ref: &str, commits: &str| {
        format!(
            r#"{{"ref":"{ref}","compare":"https://github.com/o/r/compare/a...b","repository":{{"full_name":"o/r"}},"pusher":{{"name":"ada"}},"commits":{commits}}}"#
        )
    };
    let body = push(
        "refs/heads/main",
        r#"[{"id":"aaaaaaaaaa","message":"one\nmore"},{"id":"bbb","message":"two"}]"#,
    );
    assert_eq!(
        one(handle(&delivery("push", &body, &[]))),
        event("push", "Push to main in o/r", &body)
    );
    let commit = r#"[{"id":"a","message":"m"}]"#;
    none(&handle(&delivery(
        "push",
        &push("refs/tags/v1", commit),
        &[],
    )));
    none(&handle(&delivery(
        "push",
        &push("refs/heads/main", "[]"),
        &[],
    )));
    none(&handle(&delivery(
        "push",
        &push("refs/heads/main", commit),
        &["release/*"],
    )));
}

fn alert(action: &str, cve: &str, patched: &str) -> String {
    format!(
        concat!(
            r#"{{"action":"{action}","repository":{{"full_name":"o/r"}},"alert":{{"number":4,"state":"open","html_url":"https://github.com/o/r/security/dependabot/4","#,
            r#""dependency":{{"package":{{"ecosystem":"npm","name":"lodash"}},"manifest_path":"frontend/package-lock.json","scope":"runtime"}},"#,
            r#""security_advisory":{{"ghsa_id":"GHSA-xxxx-yyyy-zzzz","cve_id":{cve},"summary":"Prototype pollution in lodash","severity":"high"}},"#,
            r#""security_vulnerability":{{"severity":"high","vulnerable_version_range":"< 4.17.21","first_patched_version":{patched}}}}}}}"#
        ),
        action = action,
        cve = cve,
        patched = patched
    )
}

#[test]
fn dependabot_alerts() {
    let body = alert(
        "created",
        r#""CVE-2021-23337""#,
        r#"{"identifier":"4.17.21"}"#,
    );
    assert_eq!(
        one(handle(&delivery("dependabot_alert", &body, &[]))),
        event(
            "dependabot.alert",
            "GH D#4: Prototype pollution in lodash",
            &body
        )
    );

    for action in ["auto_reopened", "reopened", "reintroduced"] {
        one(handle(&delivery(
            "dependabot_alert",
            &alert(action, "null", "null"),
            &[],
        )));
    }
    for action in [
        "fixed",
        "dismissed",
        "auto_dismissed",
        "assignees_changed",
        "withdrawn",
    ] {
        none(&handle(&delivery(
            "dependabot_alert",
            &alert(action, "null", "null"),
            &[],
        )));
    }
    let mut input = delivery("dependabot_alert", &alert("created", "null", "null"), &[]);
    input
        .inputs
        .insert("repositories".into(), json!(["other/*"]));
    none(&handle(&input));
    none(&handle(&delivery(
        "dependabot_alert",
        r#"{"action":"created","repository":{"full_name":"o/r"}}"#,
        &[],
    )));
}

#[test]
fn null_reads_as_go_reads_it_and_a_wrong_type_is_no_json() {
    let body = r#"{"action":"opened","repository":null,"issue":{"number":null,"title":null,"html_url":"u","user":null}}"#;
    let event = one(handle(&delivery("issues", body, &[])));
    assert_eq!(event.subject, "GH I#0:");
    assert_eq!(event.payload, sent(body));
    let output = handle(&delivery(
        "issues",
        r#"{"action":"opened","issue":{"number":"3"}}"#,
        &[],
    ));
    assert_eq!(output, Output::reject("the body is not JSON"));
}

#[test]
fn hook_json_describes_this_hook() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}

// The events added in 1.5.0, from the fixtures.

const PR_MERGED: &str = include_str!("../fixtures/pull_request_merged.json");
const PR_CLOSED: &str = include_str!("../fixtures/pull_request_closed.json");
const REVIEW_APPROVED: &str = include_str!("../fixtures/pull_request_review_approved.json");
const REVIEW_CHANGES: &str = include_str!("../fixtures/pull_request_review_changes_requested.json");
const REVIEW_COMMENT: &str = include_str!("../fixtures/pull_request_review_comment.json");
const ISSUE_COMMENT: &str = include_str!("../fixtures/issue_comment.json");
const PR_COMMENT: &str = include_str!("../fixtures/issue_comment_on_pull_request.json");
const ISSUE_CLOSED: &str = include_str!("../fixtures/issues_closed.json");
const ISSUE_REOPENED: &str = include_str!("../fixtures/issues_reopened.json");
const DEPLOY_SUCCESS: &str = include_str!("../fixtures/deployment_status_success.json");
const DEPLOY_FAILURE: &str = include_str!("../fixtures/deployment_status_failure.json");
const CREATE_TAG: &str = include_str!("../fixtures/create_tag.json");
const CODE_SCANNING: &str = include_str!("../fixtures/code_scanning_alert.json");
const SECRET_SCANNING: &str = include_str!("../fixtures/secret_scanning_alert.json");

/// `body` with the JSON value at `path` (dot-separated keys) set to `value`.
fn with(body: &str, path: &str, value: Value) -> String {
    let mut json: Value = serde_json::from_str(body).unwrap();
    let mut at = &mut json;
    for key in path.split('.') {
        at = &mut at[key];
    }
    *at = value;
    json.to_string()
}

/// A delivery of `body` as the event `kind`, with the input `name` set.
fn narrowed(kind: &str, body: &str, name: &str, value: Value) -> Output {
    let mut input = delivery(kind, body, &[]);
    input.inputs.insert(name.into(), value);
    handle(&input)
}

#[test]
fn pull_requests_merged_and_closed() {
    const SUBJECT: &str = "GH P#1347: Amazing new feature";
    assert_eq!(
        one(handle(&delivery("pull_request", PR_MERGED, &[]))),
        event("pr.merged", SUBJECT, PR_MERGED)
    );
    assert_eq!(
        one(handle(&delivery("pull_request", PR_CLOSED, &[]))),
        event("pr.closed", SUBJECT, PR_CLOSED)
    );

    // Branch, author and repository filters.
    none(&handle(&delivery(
        "pull_request",
        PR_MERGED,
        &["release/*"],
    )));
    one(handle(&delivery("pull_request", PR_MERGED, &["ma*"])));
    none(&narrowed(
        "pull_request",
        PR_MERGED,
        "authors",
        json!(["hubot"]),
    ));
    one(narrowed(
        "pull_request",
        PR_MERGED,
        "authors",
        json!(["OctoCat"]),
    ));
    none(&narrowed(
        "pull_request",
        PR_CLOSED,
        "repositories",
        json!(["other/*"]),
    ));
    one(narrowed(
        "pull_request",
        PR_CLOSED,
        "repositories",
        json!(["octocat/*"]),
    ));
}

#[test]
fn reviews() {
    const SUBJECT: &str = "GH P#1347: Amazing new feature";
    assert_eq!(
        one(handle(&delivery(
            "pull_request_review",
            REVIEW_APPROVED,
            &[],
        ))),
        event("pr.approved", SUBJECT, REVIEW_APPROVED)
    );
    assert_eq!(
        one(handle(&delivery(
            "pull_request_review",
            REVIEW_CHANGES,
            &[],
        ))),
        event("pr.changes_requested", SUBJECT, REVIEW_CHANGES)
    );
    // The REST API's spelling reads the same.
    let upper = with(REVIEW_CHANGES, "review.state", json!("CHANGES_REQUESTED"));
    assert_eq!(
        one(handle(&delivery("pull_request_review", &upper, &[]))).name,
        "pr.changes_requested"
    );
    // A review that only comments, with a summary, is a comment on the pull
    // request; one without (a single line comment, which comes as
    // `pull_request_review_comment` too), or one dismissed or edited, fires
    // nothing.
    let commented = with(REVIEW_APPROVED, "review.state", json!("commented"));
    assert_eq!(
        one(handle(&delivery("pull_request_review", &commented, &[]))),
        event("pr.commented", SUBJECT, &commented)
    );
    for body in [json!(" \n "), json!(null)] {
        let bare = with(&commented, "review.body", body);
        none(&handle(&delivery("pull_request_review", &bare, &[])));
    }
    let dismissed = with(REVIEW_APPROVED, "action", json!("dismissed"));
    none(&handle(&delivery("pull_request_review", &dismissed, &[])));
    none(&handle(&delivery(
        "pull_request_review",
        r#"{"action":"submitted","repository":{"full_name":"o/r"},"review":{"state":"approved"}}"#,
        &[],
    )));
    none(&handle(&delivery(
        "pull_request_review",
        REVIEW_APPROVED,
        &["dev"],
    )));
    none(&narrowed(
        "pull_request_review",
        REVIEW_APPROVED,
        "authors",
        json!(["hubot"]),
    ));
}

#[test]
fn comments() {
    const SUBJECT: &str = "GH P#1347: Amazing new feature";
    assert_eq!(
        one(handle(&delivery(
            "pull_request_review_comment",
            REVIEW_COMMENT,
            &[],
        ))),
        event("pr.commented", SUBJECT, REVIEW_COMMENT)
    );
    none(&handle(&delivery(
        "pull_request_review_comment",
        REVIEW_COMMENT,
        &["dev"],
    )));
    let edited = with(REVIEW_COMMENT, "action", json!("edited"));
    none(&handle(&delivery(
        "pull_request_review_comment",
        &edited,
        &[],
    )));
    let no_comment = with(REVIEW_COMMENT, "comment", Value::Null);
    none(&handle(&delivery(
        "pull_request_review_comment",
        &no_comment,
        &[],
    )));

    assert_eq!(
        one(handle(&delivery("issue_comment", PR_COMMENT, &[]))),
        event("pr.commented", SUBJECT, PR_COMMENT)
    );
    // Its payload names no branch: it passes the branch filter.
    one(handle(&delivery("issue_comment", PR_COMMENT, &["dev"])));
    none(&narrowed(
        "issue_comment",
        PR_COMMENT,
        "authors",
        json!(["hubot"]),
    ));

    assert_eq!(
        one(handle(&delivery("issue_comment", ISSUE_COMMENT, &[]))),
        event("comment.created", "GH I#1347: Found a bug", ISSUE_COMMENT)
    );
    // Authors are pull request authors only.
    one(narrowed(
        "issue_comment",
        ISSUE_COMMENT,
        "authors",
        json!(["hubot"]),
    ));
    none(&handle(&delivery(
        "issue_comment",
        &with(ISSUE_COMMENT, "action", json!("deleted")),
        &[],
    )));
    none(&handle(&delivery(
        "issue_comment",
        r#"{"action":"created","repository":{"full_name":"o/r"},"issue":{"number":1}}"#,
        &[],
    )));
}

#[test]
fn issues_closed_and_reopened() {
    assert_eq!(
        one(handle(&delivery("issues", ISSUE_CLOSED, &[]))),
        event("issue.closed", "GH I#1347: Found a bug", ISSUE_CLOSED)
    );
    assert_eq!(
        one(handle(&delivery("issues", ISSUE_REOPENED, &[]))),
        event("issue.reopened", "GH I#1347: Found a bug", ISSUE_REOPENED)
    );
    none(&handle(&delivery(
        "issues",
        r#"{"action":"closed","repository":{"full_name":"o/r"}}"#,
        &[],
    )));
    none(&narrowed(
        "issues",
        ISSUE_CLOSED,
        "repositories",
        json!(["other/*"]),
    ));
}

#[test]
fn deployments() {
    assert_eq!(
        one(handle(&delivery("deployment_status", DEPLOY_SUCCESS, &[]))),
        event(
            "deploy.succeeded",
            "Deploy succeeded to production in octocat/Hello-World",
            DEPLOY_SUCCESS
        )
    );
    // Deployments name no branch to watch: they pass the branch filter.
    one(handle(&delivery(
        "deployment_status",
        DEPLOY_SUCCESS,
        &["dev"],
    )));

    let event = one(handle(&delivery("deployment_status", DEPLOY_FAILURE, &[])));
    assert_eq!(event.name, "deploy.failed");
    assert_eq!(
        event.subject,
        "Deploy failed to production in octocat/Hello-World"
    );
    let errored = with(DEPLOY_FAILURE, "deployment_status.state", json!("error"));
    let event = one(handle(&delivery("deployment_status", &errored, &[])));
    assert_eq!(event.name, "deploy.failed");
    assert_eq!(
        event.subject,
        "Deploy errored to production in octocat/Hello-World"
    );

    // A bare status: the deployment's environment.
    let bare = r#"{"action":"created","repository":{"full_name":"o/r"},"deployment":{"environment":"qa","ref":"main","sha":"abc"},"deployment_status":{"state":"success"}}"#;
    let event = one(handle(&delivery("deployment_status", bare, &[])));
    assert_eq!(event.subject, "Deploy succeeded to qa in o/r");

    for state in ["pending", "queued", "in_progress", "inactive"] {
        let body = with(DEPLOY_SUCCESS, "deployment_status.state", json!(state));
        none(&handle(&delivery("deployment_status", &body, &[])));
    }
    none(&handle(&delivery(
        "deployment_status",
        r#"{"action":"created","repository":{"full_name":"o/r"}}"#,
        &[],
    )));
}

#[test]
fn tags() {
    assert_eq!(
        one(handle(&delivery("create", CREATE_TAG, &[]))),
        event(
            "tag.created",
            "GitHub tag v1.2.0 in octocat/Hello-World",
            CREATE_TAG
        )
    );
    // A tag is no branch: it passes the branch filter.
    one(handle(&delivery("create", CREATE_TAG, &["main"])));
    let branch = with(CREATE_TAG, "ref_type", json!("branch"));
    none(&handle(&delivery("create", &branch, &[])));
}

#[test]
fn security_alerts() {
    assert_eq!(
        one(handle(&delivery("code_scanning_alert", CODE_SCANNING, &[]))),
        event(
            "security.alert",
            "GH C#42: Arbitrary file write during zip extraction",
            CODE_SCANNING
        )
    );
    // A rule with no description: its id.
    let bare = r#"{"action":"reopened_by_user","repository":{"full_name":"o/r"},"ref":"","alert":{"number":1,"html_url":"u","rule":{"id":"r1","severity":"warning"},"tool":{"name":"t"}}}"#;
    assert_eq!(
        one(handle(&delivery("code_scanning_alert", bare, &[]))),
        event("security.alert", "GH C#1: r1", bare)
    );
    for action in ["fixed", "closed_by_user", "appeared_in_branch"] {
        let body = with(CODE_SCANNING, "action", json!(action));
        none(&handle(&delivery("code_scanning_alert", &body, &[])));
    }

    assert_eq!(
        one(handle(&delivery(
            "secret_scanning_alert",
            SECRET_SCANNING,
            &[],
        ))),
        event(
            "security.alert",
            "GH S#42: GitHub Personal Access Token",
            SECRET_SCANNING
        )
    );
    let leaked = with(SECRET_SCANNING, "action", json!("publicly_leaked"));
    let event = one(handle(&delivery("secret_scanning_alert", &leaked, &[])));
    assert_eq!(event.subject, "GH S#42: GitHub Personal Access Token");
    assert_eq!(event.payload, sent(&leaked));
    for action in ["resolved", "validated", "assigned"] {
        let body = with(SECRET_SCANNING, "action", json!(action));
        none(&handle(&delivery("secret_scanning_alert", &body, &[])));
    }
    // An alert of the wrong shape fires nothing.
    none(&handle(&delivery(
        "secret_scanning_alert",
        r#"{"action":"created","repository":{"full_name":"o/r"},"alert":{"number":"1"}}"#,
        &[],
    )));
    none(&narrowed(
        "secret_scanning_alert",
        SECRET_SCANNING,
        "repositories",
        json!(["x/*"]),
    ));
}

#[test]
fn an_unmapped_event_writes_nothing() {
    // Signed and well-formed, but no event the hook reads.
    for kind in ["star", "watch", "fork", "label", "ping"] {
        none(&handle(&delivery(kind, PR_MERGED, &[])));
    }
    none(&handle(&delivery(
        "pull_request",
        &with(PR_MERGED, "action", json!("synchronize")),
        &[],
    )));
}
