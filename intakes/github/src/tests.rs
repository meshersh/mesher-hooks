// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Go intake's tests (agentrq/agentrq `wasm-hooks/github/main_test.go`),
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
//!
//! The `projects_v2_item` fixtures are GitHub's own examples, copied as they
//! are from `payload-examples/api.github.com/projects_v2_item` of
//! <https://github.com/octokit/webhooks>, which has none for `deleted`,
//! `projects_v2` and `projects_v2_status_update`: those are built like the
//! rest.

use mesher_intake_sdk::{Request, hmac_sha256_hex};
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

/// The event `name` with `body` as its payload, keyed by the delivery.
fn event(name: &str, body: &str) -> EventOut {
    EventOut {
        name: name.into(),
        dedup_key: "d-1".into(),
        payload: sent(body),
    }
}

fn workflow_run(branch: &str, conclusion: &str) -> String {
    format!(
        r#"{{"action":"completed","repository":{{"full_name":"agentrq/agentrq"}},"workflow_run":{{"name":"test","head_branch":"{branch}","head_sha":"5c9201cf0000","conclusion":"{conclusion}","html_url":"https://github.com/agentrq/agentrq/actions/runs/1","head_commit":{{"message":"fix: it\nbody","author":{{"name":"Ada"}}}}}}}}"#
    )
}

#[test]
fn the_manifest_declares_its_inputs_and_events() {
    let manifest = manifest();
    assert_eq!(
        (manifest.name.as_str(), manifest.version.as_str()),
        ("github", "3.1.1")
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
    assert_eq!(manifest.events.len(), 36);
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
        event("ci.failed", &body)
    );

    let event = one(handle(&delivery(
        "workflow_run",
        &workflow_run("main", "timed_out"),
        &[],
    )));
    assert_eq!(event.name, "ci.failed");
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
        event("pr.opened", &body)
    );

    let reviewer = r#","requested_reviewer":{"login":"bob"}"#;
    let body = pull_request("review_requested", reviewer);
    assert_eq!(
        one(handle(&delivery("pull_request", &body, &[]))),
        event("pr.review_requested", &body)
    );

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
        event("pr.labeled", &body("code-review", "mustafaturan"))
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
        event("issue.opened", body)
    );

    let body = r#"{"action":"published","repository":{"full_name":"o/r"},"release":{"tag_name":"v1.0.0","name":"One","html_url":"https://github.com/o/r/releases/tag/v1.0.0"}}"#;
    assert_eq!(
        one(handle(&delivery("release", body, &[]))),
        event("release.published", body)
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
        event("push", &body)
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
        event("dependabot.alert", &body)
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
    assert_eq!(event.name, "issue.opened");
    assert_eq!(event.payload, sent(body));
    let output = handle(&delivery(
        "issues",
        r#"{"action":"opened","issue":{"number":"3"}}"#,
        &[],
    ));
    assert_eq!(output, Output::reject("the body is not JSON"));
}

#[test]
fn hook_json_describes_this_intake() {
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
    assert_eq!(
        one(handle(&delivery("pull_request", PR_MERGED, &[]))),
        event("pr.merged", PR_MERGED)
    );
    assert_eq!(
        one(handle(&delivery("pull_request", PR_CLOSED, &[]))),
        event("pr.closed", PR_CLOSED)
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
    assert_eq!(
        one(handle(&delivery(
            "pull_request_review",
            REVIEW_APPROVED,
            &[],
        ))),
        event("pr.approved", REVIEW_APPROVED)
    );
    assert_eq!(
        one(handle(&delivery(
            "pull_request_review",
            REVIEW_CHANGES,
            &[],
        ))),
        event("pr.changes_requested", REVIEW_CHANGES)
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
        event("pr.commented", &commented)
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
    assert_eq!(
        one(handle(&delivery(
            "pull_request_review_comment",
            REVIEW_COMMENT,
            &[],
        ))),
        event("pr.commented", REVIEW_COMMENT)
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
        event("pr.commented", PR_COMMENT)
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
        event("comment.created", ISSUE_COMMENT)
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
        event("issue.closed", ISSUE_CLOSED)
    );
    assert_eq!(
        one(handle(&delivery("issues", ISSUE_REOPENED, &[]))),
        event("issue.reopened", ISSUE_REOPENED)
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
        event("deploy.succeeded", DEPLOY_SUCCESS)
    );
    // Deployments name no branch to watch: they pass the branch filter.
    one(handle(&delivery(
        "deployment_status",
        DEPLOY_SUCCESS,
        &["dev"],
    )));

    let failed = one(handle(&delivery("deployment_status", DEPLOY_FAILURE, &[])));
    assert_eq!(failed.name, "deploy.failed");
    let errored = with(DEPLOY_FAILURE, "deployment_status.state", json!("error"));
    let errored = one(handle(&delivery("deployment_status", &errored, &[])));
    assert_eq!(errored.name, "deploy.failed");

    // A bare status, with its deployment.
    let bare = r#"{"action":"created","repository":{"full_name":"o/r"},"deployment":{"environment":"qa","ref":"main","sha":"abc"},"deployment_status":{"state":"success"}}"#;
    assert_eq!(
        one(handle(&delivery("deployment_status", bare, &[]))),
        event("deploy.succeeded", bare)
    );
    // A status without its deployment fires nothing.
    let alone = r#"{"action":"created","repository":{"full_name":"o/r"},"deployment_status":{"state":"success"}}"#;
    none(&handle(&delivery("deployment_status", alone, &[])));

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
        event("tag.created", CREATE_TAG)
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
        event("security.alert", CODE_SCANNING)
    );
    // A bare alert: a rule with no description.
    let bare = r#"{"action":"reopened_by_user","repository":{"full_name":"o/r"},"ref":"","alert":{"number":1,"html_url":"u","rule":{"id":"r1","severity":"warning"},"tool":{"name":"t"}}}"#;
    assert_eq!(
        one(handle(&delivery("code_scanning_alert", bare, &[]))),
        event("security.alert", bare)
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
        event("security.alert", SECRET_SCANNING)
    );
    let leaked = with(SECRET_SCANNING, "action", json!("publicly_leaked"));
    let event = one(handle(&delivery("secret_scanning_alert", &leaked, &[])));
    assert_eq!(event.name, "security.alert");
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
    // Signed and well-formed, but no event the intake reads.
    for kind in ["star", "watch", "fork", "label", "ping"] {
        none(&handle(&delivery(kind, PR_MERGED, &[])));
    }
    none(&handle(&delivery(
        "pull_request",
        &with(PR_MERGED, "action", json!("synchronize")),
        &[],
    )));
}

/// Every GitHub Projects delivery: its `X-GitHub-Event`, its body and the
/// event it becomes.
const PROJECT_DELIVERIES: [(&str, &str, &str); 15] = [
    (
        "projects_v2_item",
        include_str!("../fixtures/projects_v2_item_archived.json"),
        "project_item.archived",
    ),
    (
        "projects_v2_item",
        include_str!("../fixtures/projects_v2_item_converted.json"),
        "project_item.converted",
    ),
    (
        "projects_v2_item",
        include_str!("../fixtures/projects_v2_item_created.json"),
        "project_item.created",
    ),
    (
        "projects_v2_item",
        include_str!("../fixtures/projects_v2_item_deleted.json"),
        "project_item.deleted",
    ),
    (
        "projects_v2_item",
        include_str!("../fixtures/projects_v2_item_edited.json"),
        "project_item.updated",
    ),
    (
        "projects_v2_item",
        include_str!("../fixtures/projects_v2_item_reordered.json"),
        "project_item.reordered",
    ),
    (
        "projects_v2_item",
        include_str!("../fixtures/projects_v2_item_restored.json"),
        "project_item.restored",
    ),
    (
        "projects_v2",
        include_str!("../fixtures/projects_v2_closed.json"),
        "project.closed",
    ),
    (
        "projects_v2",
        include_str!("../fixtures/projects_v2_created.json"),
        "project.created",
    ),
    (
        "projects_v2",
        include_str!("../fixtures/projects_v2_deleted.json"),
        "project.deleted",
    ),
    (
        "projects_v2",
        include_str!("../fixtures/projects_v2_edited.json"),
        "project.updated",
    ),
    (
        "projects_v2",
        include_str!("../fixtures/projects_v2_reopened.json"),
        "project.reopened",
    ),
    (
        "projects_v2_status_update",
        include_str!("../fixtures/projects_v2_status_update_created.json"),
        "project_status_update.created",
    ),
    (
        "projects_v2_status_update",
        include_str!("../fixtures/projects_v2_status_update_edited.json"),
        "project_status_update.updated",
    ),
    (
        "projects_v2_status_update",
        include_str!("../fixtures/projects_v2_status_update_deleted.json"),
        "project_status_update.deleted",
    ),
];

#[test]
fn every_projects_delivery_writes_its_event() {
    for (kind, body, name) in PROJECT_DELIVERIES {
        assert_eq!(
            one(handle(&delivery(kind, body, &[]))),
            event(name, body),
            "{name}"
        );
    }
}

#[test]
fn projects_events_name_no_repository_and_pass_every_filter() {
    for (kind, body, name) in PROJECT_DELIVERIES {
        let mut input = delivery(kind, body, &["release/*"]);
        for (filter, value) in [
            ("repositories", "other/*"),
            ("labels", "bug"),
            ("authors", "hubot"),
        ] {
            input.inputs.insert(filter.into(), json!([value]));
        }
        assert_eq!(one(handle(&input)).name, name);
    }
}

#[test]
fn a_projects_delivery_is_read_by_its_event_action_and_object() {
    let (_, item, _) = PROJECT_DELIVERIES[4];
    // An action GitHub does not document for the event.
    none(&handle(&delivery(
        "projects_v2_item",
        &with(item, "action", json!("closed")),
        &[],
    )));
    // Another event's body: classic projects, and a project without its own.
    none(&handle(&delivery("project", item, &[])));
    none(&handle(&delivery("projects_v2", item, &[])));
    none(&handle(&delivery(
        "projects_v2_item",
        &with(item, "projects_v2_item", Value::Null),
        &[],
    )));
    // The signature is checked first, as for every event.
    let mut input = delivery("projects_v2_item", item, &[]);
    input.request.body.push(b' ');
    assert_eq!(
        handle(&input),
        Output::reject("X-Hub-Signature-256 does not match the webhook secret")
    );
}

// The recorded requests of `tests/fixtures`, which workflows copy (see the
// README there): each body as its file's exact bytes, with the headers and
// the registration's inputs `requests.json` gives it.

const REQUESTS: &str = include_str!("../tests/fixtures/requests.json");
const RECORDED_PR_OPENED: &str = include_str!("../tests/fixtures/pr.opened.json");
const RECORDED_PR_REVIEW_REQUESTED: &str =
    include_str!("../tests/fixtures/pr.review_requested.json");
const RECORDED_RELEASE_PUBLISHED: &str = include_str!("../tests/fixtures/release.published.json");

/// The request `requests.json` records for `file`, carrying `body`, to a
/// registration with the inputs it names; and the event it says the
/// request writes.
fn recorded(file: &str, body: &str) -> (HandleInput, String) {
    let recorded: Value = serde_json::from_str(REQUESTS).unwrap();
    let request = recorded["requests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|request| request["file"] == file)
        .unwrap_or_else(|| panic!("requests.json records no {file}"));
    let headers = request["headers"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(name, value)| {
            let value = value.as_str().unwrap().to_owned();
            (name.to_ascii_lowercase(), vec![value])
        })
        .collect();
    let input = HandleInput {
        abi_version: 1,
        registration_id: "r1".into(),
        request: Request {
            method: "POST".into(),
            path: "/".into(),
            headers,
            body: body.as_bytes().to_vec(),
            ..Request::default()
        },
        inputs: recorded["inputs"].as_object().unwrap().clone(),
        now: String::new(),
    };
    (input, request["event"].as_str().unwrap().to_owned())
}

#[test]
fn every_recorded_request_writes_its_event_with_the_body_as_sent() {
    let cases = [
        (
            "pr.opened.json",
            RECORDED_PR_OPENED,
            "pr.opened",
            "00000000-0000-4000-8000-000000000001",
        ),
        (
            "pr.review_requested.json",
            RECORDED_PR_REVIEW_REQUESTED,
            "pr.review_requested",
            "00000000-0000-4000-8000-000000000002",
        ),
        (
            "release.published.json",
            RECORDED_RELEASE_PUBLISHED,
            "release.published",
            "00000000-0000-4000-8000-000000000003",
        ),
    ];
    let recorded_files: Value = serde_json::from_str(REQUESTS).unwrap();
    assert_eq!(
        recorded_files["requests"].as_array().unwrap().len(),
        cases.len()
    );
    for (file, body, name, key) in cases {
        let (input, event) = recorded(file, body);
        assert_eq!(event, name, "{file}");
        assert_eq!(
            one(handle(&input)),
            EventOut {
                name: name.into(),
                dedup_key: key.into(),
                payload: serde_json::from_str(body).unwrap(),
            },
            "{file}"
        );
    }
}
