// Copyright 2027 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

use mesher_intake_sdk::{Request, hmac_sha256_hex};
use serde_json::{Map, json};

use super::*;

// The fixtures are Sentry's own examples, from
// <https://github.com/getsentry/sentry-docs/tree/master/docs/integrations/integration-platform/webhooks>
// (served at docs.sentry.io/organization/integrations/integration-platform/webhooks/):
// `seer.*.json` are `seer.mdx`'s, under their headings, and
// `activity_alert.triggered.json` is `activity-alerts.mdx`'s, as they are;
// `comment.updated.json` is `comments.mdx`'s with its `action` `updated`,
// one of the actions the page lists; `issue.regressed.json` and
// `issue.escalating.json` are `issues.mdx`'s with `action` `unresolved` and
// the `substatus` the page says such an issue has.
const REGRESSED: &str = include_str!("../fixtures/issue.regressed.json");
const ESCALATING: &str = include_str!("../fixtures/issue.escalating.json");
const COMMENT_UPDATED: &str = include_str!("../fixtures/comment.updated.json");
const ACTIVITY: &str = include_str!("../fixtures/activity_alert.triggered.json");
const ROOT_CAUSE: &str = include_str!("../fixtures/seer.root_cause_completed.json");
const SOLUTION: &str = include_str!("../fixtures/seer.solution_completed.json");
const PR_CREATED: &str = include_str!("../fixtures/seer.pr_created.json");
const STOPPED: &str = include_str!("../fixtures/seer.stopped.json");
const ERRORED: &str = include_str!("../fixtures/seer.errored.json");

const SECRET: &str = "s3cret";

/// A delivery of `resource` signed with [`SECRET`], to a registration that
/// watches `projects` (none: every one).
fn delivery(resource: &str, body: impl AsRef<[u8]>, projects: &[&str]) -> HandleInput {
    let body = body.as_ref();
    let mut inputs = Map::new();
    inputs.insert("clientSecret".into(), json!(SECRET));
    if !projects.is_empty() {
        inputs.insert("projects".into(), json!(projects));
    }
    let headers = [
        ("sentry-hook-resource", resource.to_owned()),
        ("request-id", "r-1".to_owned()),
        (
            "sentry-hook-signature",
            hmac_sha256_hex(SECRET.as_bytes(), body),
        ),
    ];
    HandleInput {
        abi_version: 1,
        registration_id: "r1".into(),
        request: Request {
            method: "POST".into(),
            path: "/".into(),
            headers: headers
                .into_iter()
                .map(|(name, value)| (name.to_owned(), vec![value]))
                .collect(),
            body: body.to_vec(),
            ..Request::default()
        },
        inputs,
        now: String::new(),
    }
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
    // Only the name, the body and the key.
    event
}

fn none(output: &Output) {
    assert!(output.accept && output.events.is_empty(), "{output:?}");
    assert_eq!(output.reason, "");
}

fn rejected(output: &Output, reason: &str) {
    assert!(!output.accept, "{output:?}");
    assert_eq!(output.reason, reason);
    assert_eq!(output.events, []);
}

/// The event `name` with the dedup key `key`, and the delivery `body` as
/// Sentry sent it as its payload.
fn sent(name: &str, key: &str, body: &str) -> EventOut {
    EventOut {
        name: name.into(),
        dedup_key: key.into(),
        payload: serde_json::from_str(body).unwrap(),
    }
}

const NOT_SIGNED: &str = "Sentry-Hook-Signature does not match the client secret";
const NOT_JSON: &str = "the body is not JSON";

#[test]
fn declares_its_inputs_and_events() {
    let mut manifest = serde_json::to_value(manifest()).unwrap();
    let icon = manifest["icon"].take();
    assert!(
        icon.as_str()
            .unwrap()
            .starts_with("data:image/svg+xml;base64,")
    );
    assert_eq!(
        manifest,
        json!({
            "abiVersion": 1, "name": "sentry", "version": "3.1.1", "icon": null,
            "description": "Issues, errors, issue, metric and activity alerts, comments and Seer runs. Checks Sentry-Hook-Signature.",
            "inputs": [
                {"name": "clientSecret", "label": "Client secret of the Sentry integration", "type": "string", "secret": true, "fromProvider": true, "required": true},
                {"name": "projects", "label": "Project slugs (empty is every project; Seer runs name none, so a registration with projects takes none)", "placeholder": "backend, web", "type": "array", "items": "string"},
            ],
            "events": [
                {"name": "issue.created", "description": "A new issue was created"},
                {"name": "issue.unresolved", "description": "A resolved or archived issue came back"},
                {"name": "issue.regressed", "description": "A resolved issue came back (also sent as issue.unresolved)"},
                {"name": "issue.escalating", "description": "An archived issue is escalating (also sent as issue.unresolved)"},
                {"name": "issue.assigned", "description": "An issue was assigned"},
                {"name": "issue.resolved", "description": "An issue was resolved"},
                {"name": "issue.archived", "description": "An issue was archived"},
                {"name": "error.created", "description": "An error event was received"},
                {"name": "alert.triggered", "description": "An issue alert rule fired"},
                {"name": "metric_alert.critical", "description": "A metric alert went critical"},
                {"name": "metric_alert.warning", "description": "A metric alert went to warning"},
                {"name": "metric_alert.resolved", "description": "A metric alert was resolved"},
                {"name": "comment.created", "description": "A comment was added to an issue"},
                {"name": "comment.updated", "description": "A comment on an issue was edited"},
                {"name": "activity_alert.triggered", "description": "An alert on issue activity fired, such as Seer finding a root cause"},
                {"name": "seer.root_cause_completed", "description": "Seer found the root cause of an issue"},
                {"name": "seer.solution_completed", "description": "Seer proposed a fix for an issue"},
                {"name": "seer.pr_created", "description": "Seer opened pull requests with a fix"},
                {"name": "seer.stopped", "description": "A Seer run stopped early, saying what to do about it"},
                {"name": "seer.errored", "description": "A Seer run failed"},
            ],
        })
    );
}

#[test]
fn the_signature_is_checked() {
    let mut input = delivery("installation", "{}", &[]);
    input.request.body = br#"{"changed":true}"#.to_vec();
    rejected(&handle(&input), NOT_SIGNED);

    let mut input = delivery("installation", "{}", &[]);
    input
        .request
        .headers
        .insert("sentry-hook-signature".into(), vec!["not hex".into()]);
    rejected(&handle(&input), NOT_SIGNED);

    let mut input = delivery("installation", "{}", &[]);
    input.request.headers.remove("sentry-hook-signature");
    rejected(&handle(&input), NOT_SIGNED);

    let mut input = delivery("installation", "{}", &[]);
    input.inputs.insert("clientSecret".into(), json!("other"));
    rejected(&handle(&input), NOT_SIGNED);

    rejected(&handle(&delivery("issue", "not json", &[])), NOT_JSON);
    none(&handle(&delivery(
        "installation",
        r#"{"action":"created","data":{"installation":{"uuid":"u"}}}"#,
        &[],
    )));
}

#[test]
fn a_secret_must_be_a_string_and_the_signature_hex_in_any_case() {
    let mut input = delivery("installation", "{}", &[]);
    input.inputs.insert("clientSecret".into(), json!(5));
    rejected(&handle(&input), NOT_SIGNED);
    input.inputs.insert("clientSecret".into(), json!(""));
    rejected(&handle(&input), NOT_SIGNED);

    let mut input = delivery("installation", "{}", &[]);
    let upper = hmac_sha256_hex(SECRET.as_bytes(), b"{}").to_uppercase();
    input
        .request
        .headers
        .insert("sentry-hook-signature".into(), vec![upper]);
    none(&handle(&input));
}

fn issue(action: &str, assigned_to: &str) -> String {
    format!(
        r#"{{"action":"{action}","actor":{{"type":"application","id":"sentry","name":"Sentry"}},"data":{{"issue":{{"id":"1234567890","shortId":"PYTHON-Y","title":"ZeroDivisionError: division by zero","culprit":"app.views in index","level":"fatal","count":"3","userCount":2,"web_url":"https://acme.sentry.io/issues/1234567890/","project":{{"id":"1","slug":"python"}},"assignedTo":{assigned_to}}}}}}}"#
    )
}

#[test]
fn issues() {
    let body = issue("created", "null");
    assert_eq!(
        one(handle(&delivery("issue", &body, &[]))),
        sent("issue.created", "r-1", &body)
    );

    for action in ["resolved", "archived", "unresolved", "assigned"] {
        let body = issue(action, r#"{"type":"team","id":"3","name":"backend"}"#);
        let e = one(handle(&delivery("issue", &body, &[])));
        assert_eq!(e.name, format!("issue.{action}"));
        assert_eq!(e.payload, serde_json::from_str::<Value>(&body).unwrap());
    }

    let e = one(handle(&delivery("issue", issue("ignored", "null"), &[])));
    assert_eq!(e.name, "issue.archived");

    none(&handle(&delivery("issue", issue("deleted", "null"), &[])));
    none(&handle(&delivery(
        "issue",
        r#"{"action":"created","data":{}}"#,
        &[],
    )));
    none(&handle(&delivery(
        "issue",
        issue("created", "null"),
        &["web"],
    )));
    one(handle(&delivery(
        "issue",
        issue("created", "null"),
        &["web", "python"],
    )));
}

fn error_event(issue_id: &str, url: &str) -> String {
    format!(
        r#"{{"event_id":"bb78c1407cea4519aa397afc059c793d","issue_id":{issue_id},"title":"ReferenceError: blooopy is not defined","culprit":"?(runner)","level":"error","url":"{url}","web_url":"https://sentry.io/organizations/acme/issues/1170820242/events/bb78c1407cea4519aa397afc059c793d/"}}"#
    )
}

const EVENT_URL: &str =
    "https://sentry.io/api/0/projects/acme/front-end/events/bb78c1407cea4519aa397afc059c793d/";

#[test]
fn errors() {
    let body = format!(
        r#"{{"action":"created","data":{{"error":{}}}}}"#,
        error_event(r#""1170820242""#, EVENT_URL)
    );
    assert_eq!(
        one(handle(&delivery("error", &body, &[]))),
        sent("error.created", "r-1", &body)
    );

    one(handle(&delivery("error", &body, &["front-end"])));
    none(&handle(&delivery("error", &body, &["backend"])));
    none(&handle(&delivery(
        "error",
        body.replacen(r#""created""#, r#""updated""#, 1),
        &[],
    )));
    for url in ["", "https://sentry.io/api/0/projects/acme"] {
        let body = format!(
            r#"{{"action":"created","data":{{"error":{}}}}}"#,
            error_event(r#""1""#, url)
        );
        one(handle(&delivery("error", &body, &[])));
        none(&handle(&delivery("error", &body, &["front-end"])));
    }
}

#[test]
fn issue_alerts() {
    let body = format!(
        r#"{{"action":"triggered","data":{{"event":{},"triggered_rule":"Very Important Alert!"}}}}"#,
        error_event(r#""1170820242""#, EVENT_URL)
    );
    assert_eq!(
        one(handle(&delivery("event_alert", &body, &[]))),
        sent("alert.triggered", "r-1", &body)
    );
    none(&handle(&delivery("event_alert", &body, &["backend"])));
    none(&handle(&delivery(
        "event_alert",
        r#"{"action":"triggered","data":{}}"#,
        &[],
    )));
}

fn metric_alert(action: &str) -> String {
    format!(
        r#"{{"action":"{action}","data":{{"description_title":"Critical: Too many errors","description_text":"1000 events in the last 10 minutes\nFilter: level:error","web_url":"https://sentry.io/organizations/acme/alerts/1/","metric_alert":{{"id":"4","title":"Sacred Marmot","status":2,"alert_rule":{{"id":"7","name":"Too many errors","projects":["web","api"]}}}}}}}}"#
    )
}

#[test]
fn metric_alerts() {
    let body = metric_alert("critical");
    assert_eq!(
        one(handle(&delivery("metric_alert", &body, &[]))),
        sent("metric_alert.critical", "r-1", &body)
    );
    for action in ["warning", "resolved"] {
        let e = one(handle(&delivery("metric_alert", metric_alert(action), &[])));
        assert_eq!(e.name, format!("metric_alert.{action}"));
    }
    one(handle(&delivery(
        "metric_alert",
        metric_alert("critical"),
        &["api"],
    )));
    none(&handle(&delivery(
        "metric_alert",
        metric_alert("critical"),
        &["backend"],
    )));
    none(&handle(&delivery(
        "metric_alert",
        metric_alert("triggered"),
        &[],
    )));
    none(&handle(&delivery(
        "metric_alert",
        r#"{"action":"critical","data":{}}"#,
        &[],
    )));
}

fn comment(action: &str) -> String {
    format!(
        r#"{{"action":"{action}","actor":{{"type":"user","id":1,"name":"colleen"}},"data":{{"comment":"can an agent look at this?","project_slug":"sentry","comment_id":1234,"issue_id":100,"timestamp":"2022-03-02T21:51:44.118160Z"}}}}"#
    )
}

#[test]
fn comments() {
    let body = comment("created");
    assert_eq!(
        one(handle(&delivery("comment", &body, &[]))),
        sent("comment.created", "r-1", &body)
    );

    none(&handle(&delivery("comment", comment("deleted"), &[])));
    none(&handle(&delivery("comment", comment("created"), &["web"])));
    none(&handle(&delivery(
        "comment",
        r#"{"action":"created","data":{"issue_id":100}}"#,
        &[],
    )));
}

#[test]
fn projects_that_are_not_strings_are_empty() {
    let body = format!(
        r#"{{"action":"created","data":{{"error":{}}}}}"#,
        error_event(r#""1""#, "")
    );
    // Not a string is an empty slug, which an event with none matches.
    for projects in [json!(["x", 1]), json!(["x", null]), json!(["x", {}])] {
        let mut input = delivery("error", &body, &[]);
        input.inputs.insert("projects".into(), projects);
        one(handle(&input));
    }
    let event = body.replacen(r#""url":"""#, r#""url":"/projects/a/b/""#, 1);
    let mut input = delivery("error", event, &[]);
    input.inputs.insert("projects".into(), json!(["x", 1]));
    none(&handle(&input));
    // Not a list watches every project.
    let mut input = delivery("error", &body, &[]);
    input.inputs.insert("projects".into(), json!("x"));
    one(handle(&input));
}

#[test]
fn fields_the_intake_does_not_read_are_skipped_whatever_their_values() {
    let body =
        r#"{"action":"created","x":{"y":[1,{"z":"]}"}]},"data":{"error":{"title":{},"x":[[]]}}}"#;
    assert_eq!(
        one(handle(&delivery("error", body, &[]))).name,
        "error.created"
    );
    let body = r#"{"action":"created","data":{"triggered_rule":true,"issue":{"shortId":[],"title":40,"project":{"slug":"x"}}}}"#;
    assert_eq!(
        one(handle(&delivery("issue", body, &["x"]))).name,
        "issue.created"
    );
    let body = r#"{"action":"critical","data":{"metric_alert":{"alert_rule":{"name":7,"projects":["a"]}}}}"#;
    one(handle(&delivery("metric_alert", body, &["a"])));
}

#[test]
fn keys_name_fields_in_their_own_case_only() {
    let body = r#"{"ACTION":"created","data":{"issue":{"project":{"slug":"x"}}}}"#;
    none(&handle(&delivery("issue", body, &[])));
    let body = r#"{"action":"created","Data":{"issue":{"project":{"slug":"x"}}}}"#;
    none(&handle(&delivery("issue", body, &[])));
    let body = r#"{"action":"created","data":{"issue":{"project":{"Slug":"x"}}}}"#;
    none(&handle(&delivery("issue", body, &["x"])));
}

#[test]
fn null_is_empty() {
    none(&handle(&delivery(
        "issue",
        r#"{"action":null,"data":{"issue":{}}}"#,
        &[],
    )));
    none(&handle(&delivery(
        "issue",
        r#"{"action":"created","data":null}"#,
        &[],
    )));
    none(&handle(&delivery(
        "issue",
        r#"{"action":"created","data":{"issue":null}}"#,
        &[],
    )));
    none(&handle(&delivery(
        "comment",
        r#"{"action":"created","data":{"comment":null}}"#,
        &[],
    )));
    let body = r#"{"action":"created","data":{"issue":{"substatus":null,"project":null}}}"#;
    assert_eq!(
        one(handle(&delivery("issue", body, &[]))).name,
        "issue.created"
    );
    let body = r#"{"action":"created","data":{"comment":"x","project_slug":null}}"#;
    assert_eq!(
        one(handle(&delivery("comment", body, &[]))).name,
        "comment.created"
    );
    none(&handle(&delivery("comment", body, &["s"])));
    let body = r#"{"action":"created","data":{"error":{"url":null}}}"#;
    one(handle(&delivery("error", body, &[])));
    let body = r#"{"action":"critical","data":{"metric_alert":{"alert_rule":null}}}"#;
    one(handle(&delivery("metric_alert", body, &[])));
    let body = r#"{"action":"critical","data":{"metric_alert":{"alert_rule":{"projects":null}}}}"#;
    one(handle(&delivery("metric_alert", body, &[])));
    none(&handle(&delivery("metric_alert", body, &["a"])));
}

#[test]
fn a_body_that_is_not_a_json_object_of_the_fields_types_is_refused() {
    for body in [
        "null",
        r#""x""#,
        "",
        r#"{"action":5}"#,
        r#"{"action":"created","data":5}"#,
        r#"{"action":"created","data":{"issue":5}}"#,
        r#"{"action":"created","data":{"issue":{"project":{"slug":1}}}}"#,
        r#"{"action":"created","data":{"issue":{"substatus":5}}}"#,
        r#"{"action":"created","data":{"error":{"url":[]}}}"#,
        r#"{"action":"created","data":{"comment":5}}"#,
        r#"{"action":"created","data":{"project_slug":5}}"#,
        r#"{"action":"created","data":{"metric_alert":5}}"#,
        r#"{"action":"created","data":{"metric_alert":{"alert_rule":{"projects":"a"}}}}"#,
        r#"{"action":"created","data":{"metric_alert":{"alert_rule":{"projects":["a",1]}}}}"#,
        r#"{"action":"created","data":{"metric_alert":{"alert_rule":{"projects":["a",null]}}}}"#,
        "{\"action\":\"created\"}\u{ff}",
    ] {
        rejected(&handle(&delivery("issue", body, &[])), NOT_JSON);
    }
}

#[test]
fn of_keys_given_twice_the_later_wins_whole() {
    let body = r#"{"action":"deleted","action":"created","data":{"issue":{"project":{"slug":"x"}},"issue":{"substatus":"s"}}}"#;
    let e = one(handle(&delivery("issue", body, &[])));
    assert_eq!(e.name, "issue.created");
    // The earlier issue's project is gone with it.
    none(&handle(&delivery("issue", body, &["x"])));
}

#[test]
fn text_that_is_not_utf8_is_refused() {
    rejected(
        &handle(&delivery(
            "issue",
            b"{\"action\":\"created\",\"data\":{\"issue\":{\"title\":\"a\xffb\"}}}",
            &[],
        )),
        NOT_JSON,
    );
    rejected(
        &handle(&delivery(
            "issue",
            r#"{"action":"created","data":{"issue":{"substatus":"a\ud800b"}}}"#,
            &[],
        )),
        NOT_JSON,
    );
}

#[test]
fn an_empty_list_of_projects_watches_none_of_a_registrations() {
    let body = r#"{"action":"critical","data":{"metric_alert":{"alert_rule":{"projects":[]}}}}"#;
    none(&handle(&delivery("metric_alert", body, &["a"])));
    one(handle(&delivery("metric_alert", body, &[])));
}

#[test]
fn hook_json_describes_this_intake() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}

/// The events of an accepted request, each of which the manifest declares.
fn all(output: Output) -> Vec<EventOut> {
    assert!(output.accept, "{output:?}");
    for event in &output.events {
        assert!(
            manifest().events.iter().any(|e| e.name == event.name),
            "{} is not in the manifest",
            event.name
        );
        // Only the name, the body and the key.
    }
    output.events
}

#[test]
fn a_regression_is_also_unresolved() {
    // Each carries the whole delivery.
    assert_eq!(
        all(handle(&delivery("issue", REGRESSED, &[]))),
        [
            sent("issue.unresolved", "r-1", REGRESSED),
            sent("issue.regressed", "r-1/issue.regressed", REGRESSED),
        ]
    );
    // Projects narrow both.
    none(&handle(&delivery("issue", REGRESSED, &["web"])));
    assert_eq!(
        all(handle(&delivery("issue", REGRESSED, &["python"]))).len(),
        2
    );
    // No Request-ID: no key, rather than one every delivery shares.
    let mut input = delivery("issue", REGRESSED, &[]);
    input.request.headers.remove("request-id");
    let keys: Vec<String> = all(handle(&input))
        .into_iter()
        .map(|e| e.dedup_key)
        .collect();
    assert_eq!(keys, ["", ""]);
}

#[test]
fn an_escalation_is_also_unresolved() {
    let events = all(handle(&delivery("issue", ESCALATING, &[])));
    let names: Vec<&str> = events.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["issue.unresolved", "issue.escalating"]);
    assert_eq!(events[1].dedup_key, "r-1/issue.escalating");
    assert_eq!(events[1].payload, events[0].payload);
    // Another substatus, or another action with this one, is only itself.
    let ongoing = ESCALATING.replace("\"escalating\"", "\"ongoing\"");
    assert_eq!(
        one(handle(&delivery("issue", ongoing, &[]))).name,
        "issue.unresolved"
    );
    let resolved = ESCALATING.replace("\"action\": \"unresolved\"", "\"action\": \"resolved\"");
    assert_eq!(
        one(handle(&delivery("issue", resolved, &[]))).name,
        "issue.resolved"
    );
}

#[test]
fn a_comment_edited() {
    assert_eq!(
        one(handle(&delivery("comment", COMMENT_UPDATED, &[]))),
        sent("comment.updated", "r-1", COMMENT_UPDATED)
    );
    none(&handle(&delivery("comment", COMMENT_UPDATED, &["web"])));
}

#[test]
fn an_activity_alert() {
    assert_eq!(
        one(handle(&delivery("activity_alert", ACTIVITY, &[]))),
        sent("activity_alert.triggered", "r-1", ACTIVITY)
    );
    none(&handle(&delivery("activity_alert", ACTIVITY, &["web"])));
    one(handle(&delivery(
        "activity_alert",
        ACTIVITY,
        &["error-gen"],
    )));
    // No issue or no activity: nothing to name.
    let mut body: Value = serde_json::from_str(ACTIVITY).unwrap();
    body["data"]["activity"] = json!(null);
    none(&handle(&delivery("activity_alert", body.to_string(), &[])));
    let mut body: Value = serde_json::from_str(ACTIVITY).unwrap();
    body["data"]["issue"] = json!(null);
    none(&handle(&delivery("activity_alert", body.to_string(), &[])));
}

#[test]
fn seer_runs() {
    // A Seer run names no project: a registration narrowed to some takes
    // none.
    none(&handle(&delivery("seer", ROOT_CAUSE, &["web"])));
    for (body, name) in [
        (ROOT_CAUSE, "seer.root_cause_completed"),
        (SOLUTION, "seer.solution_completed"),
        (PR_CREATED, "seer.pr_created"),
        (STOPPED, "seer.stopped"),
        (ERRORED, "seer.errored"),
    ] {
        assert_eq!(
            one(handle(&delivery("seer", body, &[]))),
            sent(name, "r-1", body)
        );
    }
    // A completed step without its result says nothing.
    for (body, field) in [
        (ROOT_CAUSE, "root_cause"),
        (SOLUTION, "solution"),
        (STOPPED, "stop"),
    ] {
        let mut body: Value = serde_json::from_str(body).unwrap();
        body["data"][field] = json!(null);
        none(&handle(&delivery("seer", body.to_string(), &[])));
    }
}

#[test]
fn unmapped_events_write_nothing() {
    for action in [
        "root_cause_started",
        "solution_started",
        "coding_started",
        "coding_completed",
        "pr_ready_for_review",
        "pr_iteration_started",
    ] {
        let body = ROOT_CAUSE.replace("\"root_cause_completed\"", &format!("\"{action}\""));
        none(&handle(&delivery("seer", body, &[])));
    }
    for (resource, body) in [
        ("installation", ACTIVITY),
        ("preprod_artifact", ROOT_CAUSE),
        (
            "activity_alert",
            &COMMENT_UPDATED.replace("\"updated\"", "\"triggered\""),
        ),
        ("seer", ACTIVITY),
        ("issue", &REGRESSED.replace("\"unresolved\"", "\"deleted\"")),
    ] {
        none(&handle(&delivery(resource, body, &[])));
    }
    let resolved = ACTIVITY.replace("\"triggered\"", "\"resolved\"");
    none(&handle(&delivery("activity_alert", resolved, &[])));
}

#[test]
fn unknown_fields_are_skipped() {
    let body = json!({"action": "triggered", "data": {
        "issue": {"shortId": "A-1", "project": {"slug": "web"}},
        "activity": {"x": 1, "type": "t", "details": {"x": 1}},
        "solution": {"x": 1, "steps": [{"x": 1}]},
        "stop": {"x": 1},
    }});
    assert_eq!(
        one(handle(&delivery("activity_alert", body.to_string(), &[]))).name,
        "activity_alert.triggered"
    );
    let mut seer = body;
    seer["action"] = json!("solution_completed");
    assert_eq!(
        one(handle(&delivery("seer", seer.to_string(), &[]))).name,
        "seer.solution_completed"
    );
    seer["action"] = json!("stopped");
    one(handle(&delivery("seer", seer.to_string(), &[])));
}

#[test]
fn seer_and_activity_results_of_any_value_but_null_are_there() {
    for value in [json!("a"), json!([]), json!(true), json!(5)] {
        let body = json!({"action": "triggered", "data": {
            "issue": {"project": {"slug": "web"}},
            "activity": value,
        }});
        one(handle(&delivery("activity_alert", body.to_string(), &[])));
        for (action, field) in [
            ("root_cause_completed", "root_cause"),
            ("solution_completed", "solution"),
            ("stopped", "stop"),
        ] {
            let body = json!({"action": action, "data": {field: value}});
            one(handle(&delivery("seer", body.to_string(), &[])));
        }
    }
}

// The recorded requests of `tests/fixtures`, which workflows copy (see the
// README there): each body as its file's exact bytes, with the headers and
// the registration's inputs `requests.json` gives it.

const REQUESTS: &str = include_str!("../tests/fixtures/requests.json");
const RECORDED_ISSUE_CREATED: &str = include_str!("../tests/fixtures/issue.created.json");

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
    let cases = [(
        "issue.created.json",
        RECORDED_ISSUE_CREATED,
        "issue.created",
        "00000000-0000-4000-8000-000000000001",
    )];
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
