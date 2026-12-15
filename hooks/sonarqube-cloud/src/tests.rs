// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

use mesher_hook_sdk::{Request, hmac_sha256_hex};
use serde_json::{Map, json};

use super::*;

const SECRET: &str = "sonar-secret";

/// The payload example of the docs, as is: a quality gate `OK`.
const DOCS: &str = include_str!("../fixtures/docs-example.json");
/// The docs' example with its `new_coverage` condition failed (value
/// `72.5`), so the quality gate `ERROR`, and the docs' example property
/// `sonar.analysis.buildNumber` `12345`. The docs give no example of a
/// failed quality gate: those changes are written for the test.
const FAILED: &str = include_str!("../fixtures/quality-gate-failed.json");

/// A request with `signature` to a registration with `inputs` (and the
/// secret [`SECRET`]).
fn delivery(signature: Option<&str>, body: impl AsRef<[u8]>, inputs: &Value) -> HandleInput {
    let mut all = Map::new();
    all.insert("secret".into(), json!(SECRET));
    all.extend(inputs.as_object().cloned().unwrap_or_default());
    HandleInput {
        abi_version: 1,
        registration_id: "r1".into(),
        request: Request {
            method: "POST".into(),
            path: "/".into(),
            headers: signature
                .map(|sig| (SIGNATURE_HEADER.to_owned(), vec![sig.to_owned()]))
                .into_iter()
                .collect(),
            body: body.as_ref().to_vec(),
            ..Request::default()
        },
        inputs: all,
        now: String::new(),
    }
}

/// `body`, signed with [`SECRET`], to a registration with `inputs`.
fn send(body: &str, inputs: &Value) -> Output {
    let signature = hmac_sha256_hex(SECRET.as_bytes(), body.as_bytes());
    handle(&delivery(Some(&signature), body, inputs))
}

/// `fixture` with `change` made to it.
fn changed(fixture: &str, change: impl FnOnce(&mut Value)) -> String {
    let mut body: Value = serde_json::from_str(fixture).unwrap();
    change(&mut body);
    body.to_string()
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
    assert!(output.accept && output.events.is_empty(), "{output:?}");
    assert_eq!(output.reason, "");
}

fn rejected(output: &Output, reason: &str) {
    assert!(!output.accept);
    assert_eq!(output.reason, reason);
    assert_eq!(output.events, []);
}

const BAD_SIGNATURE: &str = "x-sonar-webhook-hmac-sha256 does not match the webhook secret";

#[test]
fn declares_its_inputs_and_events() {
    let mut manifest = serde_json::to_value(manifest()).unwrap();
    let icon = manifest["icon"].take();
    assert_eq!(icon, json!(svg_icon(include_str!("../icon.svg"))));
    assert_eq!(
        manifest,
        json!({
            "abiVersion": 1, "name": "sonarqube-cloud", "version": "2.0.0", "icon": null,
            "description": "Quality gates: failed, passed; analyses that failed. Checks the X-Sonar-Webhook-HMAC-SHA256 of a SonarQube Cloud webhook.",
            "inputs": [
                {"name": "secret", "label": "Secret: the same value as the webhook's Secret", "type": "string", "secret": true, "required": true},
                {"name": "projects", "label": "Project keys (empty is every project)", "placeholder": "my-org_my-project", "type": "array", "items": "string"},
            ],
            "events": [
                {"name": "quality_gate.failed", "description": "A project's quality gate failed, after an analysis or an issue update"},
                {"name": "quality_gate.passed", "description": "A project's quality gate passed, after an analysis or an issue update"},
                {"name": "analysis.failed", "description": "A project analysis failed in SonarQube Cloud (its background task)"},
            ],
        })
    );
}

#[test]
fn hook_json_describes_this_hook() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}

#[test]
fn the_icon_is_a_plain_svg() {
    let svg = include_str!("../icon.svg");
    assert!(svg.starts_with("<svg xmlns=\"http://www.w3.org/2000/svg\""));
    // No script, event handler, link or external reference.
    for unsafe_part in ["<script", " on", "href", "url(", "http:", "https:"] {
        assert!(
            !svg.replace("http://www.w3.org/2000/svg", "")
                .contains(unsafe_part),
            "{unsafe_part}"
        );
    }
}

// The docs give no signature to test against; this one is from
// `openssl dgst -sha256 -hmac sonar-secret < fixtures/quality-gate-failed.json`.
#[test]
fn checks_the_signature_of_the_raw_body() {
    let signature = "2a60a800355975a0b99b28749c9ac66dcdd90be6aa71be68d64d7db7787a87f8";
    let event = one(handle(&delivery(Some(signature), FAILED, &json!({}))));
    assert_eq!(event.name, "quality_gate.failed");
    // With spaces around it.
    one(handle(&delivery(
        Some(&format!(" {signature} ")),
        FAILED,
        &json!({}),
    )));
}

#[test]
fn rejects_a_request_without_the_right_signature() {
    rejected(&handle(&delivery(None, FAILED, &json!({}))), BAD_SIGNATURE);
    let other = hmac_sha256_hex(b"another secret", FAILED.as_bytes());
    rejected(
        &handle(&delivery(Some(&other), FAILED, &json!({}))),
        BAD_SIGNATURE,
    );
    // The body changed after it was signed.
    let signature = hmac_sha256_hex(SECRET.as_bytes(), DOCS.as_bytes());
    rejected(
        &handle(&delivery(Some(&signature), FAILED, &json!({}))),
        BAD_SIGNATURE,
    );
    // A registration without a secret takes nothing.
    let mut unset = delivery(Some(&signature), DOCS, &json!({}));
    unset.inputs.remove("secret");
    rejected(&handle(&unset), BAD_SIGNATURE);
}

#[test]
fn rejects_a_body_that_is_not_json() {
    rejected(&send("not json", &json!({})), "the body is not JSON");
}

/// The body as JSON.
fn parsed(body: &str) -> Value {
    serde_json::from_str(body).unwrap()
}

// The payload is the webhook call exactly as SonarQube Cloud sent it.
#[test]
fn a_failed_quality_gate() {
    assert_eq!(
        one(send(FAILED, &json!({}))),
        EventOut {
            name: "quality_gate.failed".into(),
            dedup_key: "AVh21JS2JepAEhwQ-b3u".into(),
            subject: "SonarQube Cloud quality gate failed: My Project".into(),
            payload: parsed(FAILED),
            faq: Vec::new(),
        }
    );
}

#[test]
fn a_passed_quality_gate_from_the_docs_example() {
    assert_eq!(
        one(send(DOCS, &json!({}))),
        EventOut {
            name: "quality_gate.passed".into(),
            dedup_key: "AVh21JS2JepAEhwQ-b3u".into(),
            subject: "SonarQube Cloud quality gate passed: My Project".into(),
            payload: parsed(DOCS),
            faq: Vec::new(),
        }
    );
}

/// "Webhooks sent because an issue update changed the quality gate status
/// do not include a `taskId`": no key.
#[test]
fn an_issue_update_that_changed_the_quality_gate_has_no_key() {
    let body = changed(FAILED, |body| {
        let body = body.as_object_mut().unwrap();
        body.remove("taskId");
        body.remove("status");
    });
    let event = one(send(&body, &json!({})));
    assert_eq!(event.name, "quality_gate.failed");
    assert_eq!(event.dedup_key, "");
    assert_eq!(event.payload, parsed(&body));
}

#[test]
fn a_failed_background_task_is_a_failed_analysis() {
    let body = changed(DOCS, |body| {
        body["status"] = json!("FAILED");
        body.as_object_mut().unwrap().remove("qualityGate");
    });
    assert_eq!(
        one(send(&body, &json!({}))),
        EventOut {
            name: "analysis.failed".into(),
            dedup_key: "AVh21JS2JepAEhwQ-b3u".into(),
            subject: "SonarQube Cloud analysis failed: My Project".into(),
            payload: parsed(&body),
            faq: Vec::new(),
        }
    );
    // A failed task wins over a quality gate it may carry.
    let body = changed(FAILED, |body| body["status"] = json!("FAILED"));
    let event = one(send(&body, &json!({})));
    assert_eq!(event.name, "analysis.failed");
    assert_eq!(event.payload, parsed(&body));
}

#[test]
fn other_statuses_write_nothing() {
    for status in ["CANCELED", "PENDING", "IN_PROGRESS"] {
        none(&send(
            &changed(FAILED, |body| body["status"] = json!(status)),
            &json!({}),
        ));
    }
    for gate in [json!("WARN"), json!("NONE"), Value::Null] {
        none(&send(
            &changed(FAILED, |body| body["qualityGate"]["status"] = gate),
            &json!({}),
        ));
    }
    // No quality gate at all, and a body of another shape.
    none(&send(
        &changed(DOCS, |body| {
            body.as_object_mut().unwrap().remove("qualityGate");
        }),
        &json!({}),
    ));
    none(&send("[]", &json!({})));
}

#[test]
fn watches_some_projects_only() {
    let watch = |projects: Value| send(FAILED, &json!({ "projects": projects }));
    one(watch(json!(["myProject"])));
    one(watch(json!(["other", " myProject "])));
    one(watch(json!([])));
    none(&watch(json!(["other"])));
    none(&watch(json!(["My Project"])));
}

#[test]
fn the_subject_names_the_project_by_name_else_key() {
    let body = changed(FAILED, |body| body["project"] = json!({"key": "myProject"}));
    assert_eq!(
        one(send(&body, &json!({}))).subject,
        "SonarQube Cloud quality gate failed: myProject"
    );
    let body = changed(DOCS, |body| body["project"] = json!({"name": "My Project"}));
    assert_eq!(
        one(send(&body, &json!({}))).subject,
        "SonarQube Cloud quality gate passed: My Project"
    );
    // No project at all; a number as the task id.
    let body = changed(DOCS, |body| {
        body.as_object_mut().unwrap().remove("project");
        body["taskId"] = json!(42);
    });
    let event = one(send(&body, &json!({})));
    assert_eq!(
        event.subject,
        "SonarQube Cloud quality gate passed: a project"
    );
    assert_eq!(event.dedup_key, "42");
    // A boolean as the task id.
    let body = changed(DOCS, |body| body["taskId"] = json!(true));
    assert_eq!(one(send(&body, &json!({}))).dedup_key, "true");
}
