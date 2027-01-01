// Copyright 2027 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! `comment.create.json` is Linear's own example from
//! <https://linear.app/developers/webhooks.md#data-change-events-payload>, as
//! it is: a comment created, whose `data` names its issue by `issueId` only.
//! The docs give no example of an issue, so `issue.create.json` and
//! `issue.update.json` are that example's envelope (actor, organization,
//! webhook, `webhookTimestamp`) around an issue filled in from the
//! documented `IssueWebhookPayload` type, every field the intake reads set; the
//! update moves it to In Progress, assigns it and adds the label `agent`, and
//! its `updatedFrom` holds the previous values of those properties.
//!
//! The fixtures of the other events are built the same way, from the
//! documented types: `issue.update.priority.json` (High to Urgent:
//! `priority`, `priorityLabel`), `issue.update.cycle.json` (added to a
//! `CycleChildWebhookPayload`: `cycleId`, `cycle`), `issue.remove.json` (the
//! update's issue removed), `issue_sla.high_risk.json` and
//! `issue_sla.breached.json` (an `IssueSlaWebhookPayload`: the docs' "Issue
//! SLA" actions `highRisk` and `breached`, the issue as `issueData` with its
//! `sla*` fields, type `IssueSLA` as the SDK's webhook client names it),
//! `comment.update.json` (the docs' comment example edited: `body`,
//! `editedAt`, and the old `body` in `updatedFrom`) and
//! `project_update.create.json` (a `ProjectUpdateWebhookPayload` with
//! health `atRisk`, one of `ProjectUpdateHealthType`'s values).

use mesher_intake_sdk::{Request, hmac_sha256_hex};
use serde_json::{Map, json};

use super::*;

const SECRET: &str = "s3cret";

/// The docs' example `webhookTimestamp` (1676056940508), 0.492 s later.
const NOW: &str = "2023-02-10T19:22:21Z";

const COMMENT: &str = include_str!("../fixtures/comment.create.json");
const CREATED: &str = include_str!("../fixtures/issue.create.json");
const UPDATED: &str = include_str!("../fixtures/issue.update.json");
const PRIORITY: &str = include_str!("../fixtures/issue.update.priority.json");
const CYCLE: &str = include_str!("../fixtures/issue.update.cycle.json");
const REMOVED: &str = include_str!("../fixtures/issue.remove.json");
const SLA_HIGH_RISK: &str = include_str!("../fixtures/issue_sla.high_risk.json");
const SLA_BREACHED: &str = include_str!("../fixtures/issue_sla.breached.json");
const COMMENT_EDITED: &str = include_str!("../fixtures/comment.update.json");
const PROJECT_UPDATE: &str = include_str!("../fixtures/project_update.create.json");

const ISSUE_ID: &str = "539068e2-ae88-4d09-bd75-22eb4a59612f";
const ISSUE_URL: &str = "https://linear.app/company/issue/LIN-1778/foo-bar";
const ORBIT: &str = "b5ea5f1f-8adc-4f52-b4bd-ab4e84cf51ba";
const ADA: &str = "aacdca22-6266-4c0a-ab3c-8fa70a26765c";

const NOT_SIGNED: &str = "Linear-Signature is not the HMAC-SHA256 of the body under the secret";

/// A delivery of `body`, signed, at [`NOW`], to a registration with `inputs`
/// besides its secret.
fn delivery(body: impl AsRef<[u8]>, inputs: &Value) -> HandleInput {
    let body = body.as_ref();
    let mut all = Map::new();
    all.insert("secret".into(), json!(SECRET));
    if let Some(inputs) = inputs.as_object() {
        all.extend(inputs.clone());
    }
    let headers = [
        ("content-type", "application/json; charset=utf-8".to_owned()),
        (
            "linear-delivery",
            "234d1a4e-b617-4388-90fe-adc3633d6b72".to_owned(),
        ),
        ("linear-event", "Issue".to_owned()),
        ("linear-signature", hmac_sha256_hex(SECRET.as_bytes(), body)),
        ("linear-timestamp", "1676056940508".to_owned()),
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
        inputs: all,
        now: NOW.into(),
    }
}

fn plain(body: impl AsRef<[u8]>) -> HandleInput {
    delivery(body, &json!({}))
}

fn with_signature(mut input: HandleInput, signature: &str) -> HandleInput {
    input
        .request
        .headers
        .insert("linear-signature".into(), vec![signature.into()]);
    input
}

/// `fixture` with `change` made to it.
fn edited(fixture: &str, change: impl FnOnce(&mut Value)) -> String {
    let mut body: Value = serde_json::from_str(fixture).unwrap();
    change(&mut body);
    body.to_string()
}

/// The events of an accepted request, each of which the manifest declares.
fn all(output: Output) -> Vec<EventOut> {
    assert!(output.accept, "{output:?}");
    assert_eq!(output.reason, "");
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

fn one(output: Output) -> EventOut {
    let [event] = <[EventOut; 1]>::try_from(all(output)).unwrap();
    event
}

fn names(output: Output) -> Vec<String> {
    all(output).into_iter().map(|e| e.name).collect()
}

fn none(output: &Output) {
    assert!(output.accept && output.events.is_empty(), "{output:?}");
    assert_eq!(output.reason, "");
}

/// The events of an issue's update besides `issue.updated`, which comes
/// first.
#[track_caller]
fn changes(output: Output) -> Vec<EventOut> {
    let mut events = all(output);
    assert_eq!(events.remove(0).name, "issue.updated");
    events
}

fn ignored(output: &Output, reason: &str) {
    assert!(output.accept && output.events.is_empty(), "{output:?}");
    assert_eq!(output.reason, reason);
}

fn rejected(output: &Output, reason: &str) {
    assert!(!output.accept);
    assert_eq!(output.reason, reason);
    assert_eq!(output.events, []);
}

/// The event `name` with `key`, and the delivery `body` as its payload.
fn sent(name: &str, key: &str, body: &str) -> EventOut {
    EventOut {
        name: name.into(),
        dedup_key: key.into(),
        payload: serde_json::from_str(body).unwrap(),
    }
}

#[test]
fn declares_its_inputs_and_events() {
    let mut manifest = serde_json::to_value(manifest()).unwrap();
    let icon = manifest["icon"].take();
    // The other entities' events come last: one for each of the table.
    let others = manifest["events"].as_array_mut().unwrap().split_off(15);
    let table =
        ENTITIES.map(|(_, _, name, description)| json!({"name": name, "description": description}));
    assert_eq!(others, table);
    assert_eq!(
        icon,
        json!(svg_icon(include_str!("../icon.svg"))),
        "the icon is icon.svg"
    );
    assert_eq!(
        manifest,
        json!({
            "abiVersion": 1, "name": "linear", "version": "3.1.1", "icon": null,
            "description": "Issues, their SLAs and comments, projects and their updates, cycles, initiatives, documents, attachments, reactions, labels, customers and users in Linear. Checks Linear-Signature.",
            "inputs": [
                {"name": "secret", "label": "Signing secret of the Linear webhook", "type": "string", "secret": true, "fromProvider": true, "required": true},
                {"name": "teams", "label": "Team keys, such as ENG (empty is every team; only issues and comments are narrowed)", "placeholder": "ENG, OPS", "type": "array", "items": "string"},
                {"name": "assignees", "label": "Assignees: Linear user ids or emails; an issue event's issue must be assigned to one (empty is any issue; other events are not narrowed)", "placeholder": "agent@example.com", "type": "array", "items": "string"},
                {"name": "labels", "label": "Labels; an issue event's issue must have one, a labeled event must add one (empty is any issue; other events are not narrowed)", "placeholder": "agent, bug", "type": "array", "items": "string"},
                {"name": "commentKeywords", "label": "Comment keywords; a comment on an issue must contain one (empty is any comment)", "placeholder": "/agent", "type": "array", "items": "string"},
                {"name": "ignore", "label": "Ignore: Linear user ids or emails whose own changes and comments never fire, such as the agent's", "placeholder": "agent@example.com", "type": "array", "items": "string"},
            ],
            "events": [
                {"name": "issue.created", "description": "An issue was created"},
                {"name": "issue.updated", "description": "An issue was changed in any way; the payload's updatedFrom says what"},
                {"name": "issue.assigned", "description": "An issue was assigned to someone"},
                {"name": "issue.status_changed", "description": "An issue moved to another status, such as In Progress or Done"},
                {"name": "issue.labeled", "description": "An issue was given a label"},
                {"name": "issue.priority_changed", "description": "An issue was given another priority, such as Urgent"},
                {"name": "issue.cycle_changed", "description": "An issue was added to a cycle, or moved to another"},
                {"name": "issue.deleted", "description": "An issue was deleted"},
                {"name": "issue.sla_set", "description": "An issue was given an SLA"},
                {"name": "issue.sla_high_risk", "description": "An issue's SLA is at high risk of being breached"},
                {"name": "issue.sla_breached", "description": "An issue's SLA was breached"},
                {"name": "comment.created", "description": "A comment was added to an issue"},
                {"name": "comment.updated", "description": "A comment on an issue was edited"},
                {"name": "comment.deleted", "description": "A comment on an issue was deleted"},
                {"name": "project_update.created", "description": "A project update was posted, with the project's health"},
            ],
        })
    );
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

#[test]
fn hook_json_describes_this_intake() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}

// The docs give no signature to test against; this one is from
// `openssl dgst -sha256 -hmac s3cret comment.create.json`.
#[test]
fn signs_the_raw_body() {
    let signature = "d04261abb0bbd5783cbf781a8135e14177425f48a2f527cd60a106cc6fd7da62";
    assert_eq!(
        hmac_sha256_hex(SECRET.as_bytes(), COMMENT.as_bytes()),
        signature
    );
    one(handle(&with_signature(plain(COMMENT), signature)));
    // In any case, and with the spaces a proxy may leave around it.
    let upper = format!(" {} ", signature.to_uppercase());
    one(handle(&with_signature(plain(COMMENT), &upper)));
}

#[test]
fn the_signature_header_is_checked() {
    for signature in [
        "",
        "d04261abb0bbd5783cbf781a8135e14177425f48a2f527cd60a106cc6fd7da6",
        "d04261abb0bbd5783cbf781a8135e14177425f48a2f527cd60a106cc6fd7da63",
        "sha256=d04261abb0bbd5783cbf781a8135e14177425f48a2f527cd60a106cc6fd7da62",
    ] {
        rejected(
            &handle(&with_signature(plain(COMMENT), signature)),
            NOT_SIGNED,
        );
    }
    // Signed with another secret.
    let other = hmac_sha256_hex(b"other", COMMENT.as_bytes());
    rejected(&handle(&with_signature(plain(COMMENT), &other)), NOT_SIGNED);
    // A body changed after signing.
    let mut input = plain(COMMENT);
    input.request.body.push(b' ');
    rejected(&handle(&input), NOT_SIGNED);
    let mut input = plain(COMMENT);
    input.request.headers.remove("linear-signature");
    rejected(&handle(&input), "Linear-Signature is missing");
}

#[test]
fn the_secret_is_needed() {
    for secret in [json!(""), json!(null), json!(7)] {
        let mut input = plain(COMMENT);
        input.inputs.insert("secret".into(), secret);
        rejected(&handle(&input), "no secret is set");
    }
}

#[test]
fn the_signed_timestamp_is_within_a_minute() {
    for now in ["2023-02-10T19:23:20.508Z", "2023-02-10T19:21:20.508Z"] {
        let mut input = plain(COMMENT);
        input.now = now.into();
        one(handle(&input));
    }
    for now in ["2023-02-10T19:23:20.509Z", "2023-02-10T19:21:20Z"] {
        let mut input = plain(COMMENT);
        input.now = now.into();
        rejected(
            &handle(&input),
            "webhookTimestamp is more than a minute from now",
        );
    }
    let mut input = plain(COMMENT);
    input.now = String::new();
    rejected(
        &handle(&input),
        "the host gave no time to check webhookTimestamp",
    );
    // The Linear-Timestamp header is not signed: only the body's counts.
    let body = edited(COMMENT, |b| b["webhookTimestamp"] = json!(null));
    rejected(&handle(&plain(body)), "the body has no webhookTimestamp");
    let body = edited(COMMENT, |b| b["webhookTimestamp"] = json!("1676056940508"));
    ignored(
        &handle(&plain(body)),
        "the body is not a Linear webhook event",
    );
    let body = edited(COMMENT, |b| {
        b.as_object_mut().unwrap().remove("webhookTimestamp");
    });
    rejected(&handle(&plain(body)), "the body has no webhookTimestamp");
}

#[test]
fn a_body_that_is_no_event_writes_nothing() {
    rejected(&handle(&plain("{")), "the body is not JSON");
    // An array reads as an envelope with nothing in it.
    rejected(&handle(&plain("[]")), "the body has no webhookTimestamp");
    for body in ["\"x\"", r#"{"action": 1}"#, r#"{"actor": 1}"#] {
        ignored(
            &handle(&plain(body)),
            "the body is not a Linear webhook event",
        );
    }
    let body = edited(CREATED, |b| b["data"] = json!("x"));
    ignored(
        &handle(&plain(body)),
        "the data of the Issue webhook is not a Linear issue",
    );
    let body = edited(COMMENT, |b| b["data"]["body"] = json!(1));
    ignored(
        &handle(&plain(body)),
        "the data of the Comment webhook is not a Linear comment",
    );
    let body = edited(SLA_BREACHED, |b| b["issueData"] = json!(1));
    ignored(
        &handle(&plain(body)),
        "the issueData of the IssueSLA webhook is not a Linear issue",
    );
    let body = edited(PROJECT_UPDATE, |b| b["data"]["health"] = json!(1));
    ignored(
        &handle(&plain(body)),
        "the data of the ProjectUpdate webhook is not a Linear project update",
    );
}

#[test]
fn fields_not_read_are_still_type_checked() {
    for (field, value) in [
        ("identifier", json!(1)),
        ("title", json!([])),
        ("priorityLabel", json!(true)),
        ("assignee", json!({"name": 1})),
    ] {
        let body = edited(CREATED, |b| b["data"][field] = value);
        ignored(
            &handle(&plain(body)),
            "the data of the Issue webhook is not a Linear issue",
        );
    }
    for issue in [json!({"identifier": 1}), json!({"title": {}})] {
        let body = edited(COMMENT, |b| b["data"]["issue"] = issue);
        ignored(
            &handle(&plain(body)),
            "the data of the Comment webhook is not a Linear comment",
        );
    }
    let body = edited(PROJECT_UPDATE, |b| {
        b["data"]["project"] = json!({"name": 1});
    });
    ignored(
        &handle(&plain(body)),
        "the data of the ProjectUpdate webhook is not a Linear project update",
    );
}

#[test]
fn unmapped_events_write_nothing() {
    for (kind, action) in [
        ("Issue", "archive"),
        ("Comment", "update"),
        ("Project", "archive"),
        ("IssueSLA", "paused"),
        ("AuditEntry", "create"),
        ("OAuthApp", "revoked"),
    ] {
        let body = edited(CREATED, |b| {
            b["type"] = json!(kind);
            b["action"] = json!(action);
        });
        none(&handle(&plain(body)));
    }
    // A comment on a project update rather than an issue.
    let body = edited(COMMENT, |b| b["data"]["issueId"] = json!(null));
    none(&handle(&plain(body)));
}

#[test]
fn an_update_of_anything_else_is_only_an_issue_updated() {
    let title = edited(UPDATED, |b| {
        b["updatedFrom"] = json!({"updatedAt": "2023-02-10T19:22:20.000Z", "title": "Foo"});
    });
    // Unassigned, and labels taken away.
    let taken_away = edited(CREATED, |b| {
        b["action"] = json!("update");
        b["updatedFrom"] =
            json!({"assigneeId": ADA, "labelIds": ["f2b1c4a5-3e8d-4c7b-9a6f-1d2e3c4b5a69", "x"]});
    });
    for body in [title, taken_away] {
        assert_eq!(names(handle(&plain(body))), ["issue.updated"]);
    }
}

#[test]
fn an_issue_created() {
    assert_eq!(
        one(handle(&plain(CREATED))),
        sent(
            "issue.created",
            &format!("issue/{ISSUE_ID}/created"),
            CREATED
        )
    );
}

#[test]
fn an_update_writes_each_change() {
    let key = |name: &str| format!("issue/{ISSUE_ID}/2023-02-10T19:22:20.400Z/{name}");
    // Each event carries the whole delivery.
    assert_eq!(
        all(handle(&plain(UPDATED))),
        [
            sent("issue.updated", &key("issue.updated"), UPDATED),
            sent("issue.assigned", &key("issue.assigned"), UPDATED),
            sent(
                "issue.status_changed",
                &key("issue.status_changed"),
                UPDATED
            ),
            sent("issue.labeled", &key("issue.labeled"), UPDATED),
        ]
    );
}

#[test]
fn labels_count_as_added_when_none_were_there() {
    for before in [json!([]), json!(null), json!("x")] {
        let body = edited(UPDATED, |b| {
            b["updatedFrom"] = json!({"labelIds": before});
        });
        assert_eq!(
            names(handle(&plain(body))),
            ["issue.updated", "issue.labeled"]
        );
    }
}

#[test]
fn teams_narrow_issues_and_comments() {
    let teams = json!({"teams": ["lin"]});
    one(handle(&delivery(CREATED, &teams)));
    none(&handle(&delivery(CREATED, &json!({"teams": ["ENG"]}))));
    let body = edited(CREATED, |b| b["data"]["team"] = json!(null));
    none(&handle(&delivery(body, &teams)));

    // The docs' comment names no team, so a registration for some teams
    // cannot tell it is one of theirs.
    none(&handle(&delivery(COMMENT, &teams)));
    let body = edited(COMMENT, |b| {
        b["data"]["issue"] = json!({"identifier": "LIN-1778", "title": "Foo bar", "url": ISSUE_URL, "team": {"key": "LIN"}});
    });
    one(handle(&delivery(&body, &teams)));
    none(&handle(&delivery(&body, &json!({"teams": ["ENG"]}))));
}

#[test]
fn assignees_narrow_issues() {
    for assignee in [ADA, "ADA@example.com"] {
        let inputs = json!({"assignees": [assignee]});
        assert_eq!(all(handle(&delivery(UPDATED, &inputs))).len(), 4);
    }
    none(&handle(&delivery(UPDATED, &json!({"assignees": [ORBIT]}))));
    // Unassigned: no assignee matches, not even an empty one.
    none(&handle(&delivery(
        CREATED,
        &json!({"assignees": [ADA, ""]}),
    )));
    // Comments carry no assignee.
    one(handle(&delivery(COMMENT, &json!({"assignees": [ORBIT]}))));
}

#[test]
fn labels_narrow_issues() {
    one(handle(&delivery(CREATED, &json!({"labels": ["bug"]}))));
    none(&handle(&delivery(CREATED, &json!({"labels": ["agent"]}))));
    // The issue has `agent` now: every change; `labeled` only adds it.
    assert_eq!(
        names(handle(&delivery(UPDATED, &json!({"labels": ["agent"]})))),
        [
            "issue.updated",
            "issue.assigned",
            "issue.status_changed",
            "issue.labeled"
        ]
    );
    // It had `Bug` before: `labeled` must add one of the labels.
    assert_eq!(
        names(handle(&delivery(UPDATED, &json!({"labels": ["Bug"]})))),
        ["issue.updated", "issue.assigned", "issue.status_changed"]
    );
    none(&handle(&delivery(UPDATED, &json!({"labels": ["docs"]}))));
    one(handle(&delivery(COMMENT, &json!({"labels": ["docs"]}))));
}

#[test]
fn ignored_users_never_fire() {
    for user in [ORBIT, "Orbit@Linear.app"] {
        let inputs = json!({"ignore": [user]});
        none(&handle(&delivery(UPDATED, &inputs)));
        none(&handle(&delivery(COMMENT, &inputs)));
    }
    assert_eq!(
        all(handle(&delivery(UPDATED, &json!({"ignore": [ADA, ""]})))).len(),
        4
    );
    // An actor deleted since is null.
    let body = edited(UPDATED, |b| b["actor"] = json!(null));
    assert_eq!(
        all(handle(&delivery(body, &json!({"ignore": [ORBIT]})))).len(),
        4
    );
}

#[test]
fn a_comment_created() {
    assert_eq!(
        one(handle(&plain(COMMENT))),
        sent(
            "comment.created",
            "comment/2174add1-f7c8-44e3-bbf3-2d60b5ea8bc9/created",
            COMMENT
        )
    );
}

#[test]
fn keywords_narrow_comments() {
    let inputs = json!({"commentKeywords": ["", "IMPROVEMENT"]});
    one(handle(&delivery(COMMENT, &inputs)));
    none(&handle(&delivery(
        COMMENT,
        &json!({"commentKeywords": ["/agent", ""]}),
    )));
    // Issues are not narrowed by keywords.
    one(handle(&delivery(
        CREATED,
        &json!({"commentKeywords": ["/agent"]}),
    )));
}

#[test]
fn missing_fields_read_as_empty() {
    let body = edited(UPDATED, |b| {
        let data = &mut b["data"];
        data["url"] = json!(null);
        data["team"] = json!({"key": "LIN", "name": null});
        data["state"] = json!({"name": "In Progress", "type": null});
        data["assignee"] = json!({"id": ADA, "name": null, "email": null});
        data["labels"] = json!([{"id": "n", "name": null}]);
        data["description"] = json!(null);
        data["title"] = json!(null);
        b["updatedFrom"] = json!({"assigneeId": null, "stateId": "s", "labelIds": ["n"]});
    });
    assert_eq!(
        names(handle(&plain(body))),
        ["issue.updated", "issue.assigned", "issue.status_changed"]
    );
    // A state with no name is no move to name.
    let body = edited(UPDATED, |b| {
        b["data"]["state"] = json!({"name": "", "type": "started"});
        b["data"]["team"] = json!({"key": "", "name": "Linear"});
        b["updatedFrom"] = json!({"stateId": "s", "assigneeId": null});
    });
    assert_eq!(
        names(handle(&plain(body))),
        ["issue.updated", "issue.assigned"]
    );
}

#[test]
fn a_priority_changed() {
    assert_eq!(
        changes(handle(&plain(PRIORITY))),
        [sent(
            "issue.priority_changed",
            &format!("issue/{ISSUE_ID}/2023-02-10T19:22:20.400Z/issue.priority_changed"),
            PRIORITY
        )]
    );
    // No label: still a change of priority.
    let body = edited(PRIORITY, |b| b["data"]["priorityLabel"] = json!(null));
    assert_eq!(
        names(handle(&plain(body))),
        ["issue.updated", "issue.priority_changed"]
    );
    // Filters hold: another team.
    none(&handle(&delivery(PRIORITY, &json!({"teams": ["OPS"]}))));
}

#[test]
fn a_cycle_changed() {
    assert_eq!(
        changes(handle(&plain(CYCLE))),
        [sent(
            "issue.cycle_changed",
            &format!("issue/{ISSUE_ID}/2023-02-10T19:22:20.400Z/issue.cycle_changed"),
            CYCLE
        )]
    );
    // A cycle with no name, but a number, is still a cycle.
    let body = edited(CYCLE, |b| b["data"]["cycle"]["name"] = json!(null));
    assert_eq!(
        names(handle(&plain(body))),
        ["issue.updated", "issue.cycle_changed"]
    );
    // Taken out of its cycle: no cycle to name.
    let body = edited(CYCLE, |b| {
        b["data"]["cycleId"] = json!(null);
        b["data"]["cycle"] = json!(null);
        b["updatedFrom"]["cycleId"] = json!("8a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d");
    });
    assert_eq!(changes(handle(&plain(body))), []);
    // Filters hold: another label.
    none(&handle(&delivery(CYCLE, &json!({"labels": ["docs"]}))));
}

#[test]
fn an_issue_deleted() {
    assert_eq!(
        one(handle(&plain(REMOVED))),
        sent(
            "issue.deleted",
            &format!("issue/{ISSUE_ID}/deleted"),
            REMOVED
        )
    );
    // Filters hold: another assignee, another label, an ignored user.
    none(&handle(&delivery(REMOVED, &json!({"assignees": [ORBIT]}))));
    none(&handle(&delivery(REMOVED, &json!({"labels": ["docs"]}))));
    none(&handle(&delivery(REMOVED, &json!({"ignore": [ORBIT]}))));
}

#[test]
fn an_sla_at_high_risk_or_breached() {
    assert_eq!(
        one(handle(&plain(SLA_HIGH_RISK))),
        sent(
            "issue.sla_high_risk",
            &format!("issue/{ISSUE_ID}/issue.sla_high_risk/2023-02-10T19:22:20.000Z"),
            SLA_HIGH_RISK
        )
    );
    // No deadline: no key, rather than one every SLA of the issue shares.
    let body = SLA_HIGH_RISK.replace(
        r#""slaBreachesAt": "2023-02-10T19:22:20.000Z""#,
        r#""slaBreachesAt": null"#,
    );
    assert_ne!(body, SLA_HIGH_RISK);
    assert_eq!(one(handle(&plain(body))).dedup_key, "");
    assert_eq!(
        one(handle(&plain(SLA_BREACHED))),
        sent(
            "issue.sla_breached",
            &format!("issue/{ISSUE_ID}/issue.sla_breached/2023-02-10T19:22:20.000Z"),
            SLA_BREACHED
        )
    );
    let set = edited(SLA_HIGH_RISK, |b| b["action"] = json!("set"));
    assert_eq!(
        one(handle(&plain(&set))),
        sent(
            "issue.sla_set",
            &format!("issue/{ISSUE_ID}/issue.sla_set/2023-02-10T19:22:20.000Z"),
            &set
        )
    );
    // Filters hold: another team, another label.
    none(&handle(&delivery(SLA_BREACHED, &json!({"teams": ["OPS"]}))));
    none(&handle(&delivery(
        SLA_BREACHED,
        &json!({"labels": ["docs"]}),
    )));
}

#[test]
fn a_comment_edited() {
    assert_eq!(
        one(handle(&plain(COMMENT_EDITED))),
        sent(
            "comment.updated",
            "comment/2174add1-f7c8-44e3-bbf3-2d60b5ea8bc9/2020-01-23T12:55:02.511Z/edited",
            COMMENT_EDITED
        )
    );
    // No time: no key, rather than one every edit of it shares.
    let timeless = COMMENT_EDITED.replace(
        r#""updatedAt": "2020-01-23T12:55:02.511Z""#,
        r#""updatedAt": null"#,
    );
    assert_ne!(timeless, COMMENT_EDITED);
    assert_eq!(one(handle(&plain(timeless))).dedup_key, "");
    // Keywords hold for an edit too.
    let with = |keywords: Value| {
        handle(&delivery(
            COMMENT_EDITED,
            &json!({"commentKeywords": keywords}),
        ))
    };
    assert_eq!(one(with(json!(["/AGENT"]))).name, "comment.updated");
    none(&with(json!(["/deploy"])));
    // An update that leaves the text as it was, such as the thread resolved.
    let body = edited(COMMENT_EDITED, |b| {
        b["updatedFrom"] = json!({"resolvedAt": null});
    });
    none(&handle(&plain(body)));
}

#[test]
fn a_comment_deleted() {
    let body = edited(COMMENT, |b| b["action"] = json!("remove"));
    assert_eq!(
        one(handle(&plain(&body))),
        sent(
            "comment.deleted",
            "comment/2174add1-f7c8-44e3-bbf3-2d60b5ea8bc9/deleted",
            &body
        )
    );
    // Keywords hold for it too.
    let inputs = json!({"commentKeywords": ["/deploy"]});
    none(&handle(&delivery(&body, &inputs)));
}

/// A delivery of `action` on an entity `kind`: the project update's, with
/// only what every entity has as its `data`.
fn entity(kind: &str, action: &str) -> String {
    edited(PROJECT_UPDATE, |b| {
        b["type"] = json!(kind);
        b["action"] = json!(action);
        b["data"] = json!({"id": "e-1", "updatedAt": "2023-02-10T19:22:20.400Z"});
    })
}

#[test]
fn every_other_entity_has_its_events() {
    for (kind, action, name, _) in ENTITIES {
        let body = entity(kind, action);
        let key = if action == "update" {
            format!("{name}/e-1/2023-02-10T19:22:20.400Z")
        } else {
            format!("{name}/e-1")
        };
        assert_eq!(one(handle(&plain(&body))), sent(name, &key, &body));
        // Only issues and comments are narrowed, but for ignored users.
        let inputs = json!({"teams": ["OPS"], "assignees": [ORBIT], "labels": ["docs"], "commentKeywords": ["/x"]});
        one(handle(&delivery(&body, &inputs)));
        none(&handle(&delivery(&body, &json!({"ignore": [ORBIT]}))));
    }
}

#[test]
fn an_entity_without_an_id_or_an_updates_time_has_no_key() {
    let keyless = |action: &str, data: Value| {
        let body = edited(&entity("Cycle", action), |b| b["data"] = data);
        one(handle(&plain(body))).dedup_key
    };
    assert_eq!(keyless("create", json!({"id": null})), "");
    assert_eq!(keyless("update", json!({"id": "e-1"})), "");
    assert_eq!(
        keyless("update", json!({"updatedAt": "2023-02-10T19:22:20.400Z"})),
        ""
    );
    let body = edited(&entity("Cycle", "create"), |b| b["data"] = json!("x"));
    ignored(
        &handle(&plain(body)),
        "the data of the Cycle webhook is not a Linear entity",
    );
}

#[test]
fn a_project_update_posted() {
    assert_eq!(
        one(handle(&plain(PROJECT_UPDATE))),
        sent(
            "project_update.created",
            "project_update/5f6e7d8c-9b0a-4c1d-8e2f-3a4b5c6d7e8f/created",
            PROJECT_UPDATE
        )
    );
    // Every health, and none.
    for health in [
        json!("onTrack"),
        json!("offTrack"),
        json!("later"),
        json!(null),
    ] {
        let body = edited(PROJECT_UPDATE, |b| b["data"]["health"] = health);
        assert_eq!(one(handle(&plain(body))).name, "project_update.created");
    }
    // Teams, assignees and labels do not narrow it; ignored users do.
    let inputs = json!({"teams": ["OPS"], "assignees": [ORBIT], "labels": ["docs"]});
    one(handle(&delivery(PROJECT_UPDATE, &inputs)));
    none(&handle(&delivery(
        PROJECT_UPDATE,
        &json!({"ignore": [ORBIT]}),
    )));
}
