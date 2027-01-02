// Copyright 2027 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

use base64::{Engine as _, engine::general_purpose::STANDARD};
use hmac::{Hmac, KeyInit, Mac};
use mesher_intake_sdk::{HandshakeBody, Request};
use serde_json::json;
use sha2::Sha256;

use super::*;

/// The fixtures' signed headers, computed apart from the intake (see
/// `tests/fixtures/README.md`).
const SIGNED: &str = include_str!("../tests/fixtures/signed.json");

const TASK_CREATED: &str = include_str!("../tests/fixtures/task_created.json");
const TASK_COMPLETED: &str = include_str!("../tests/fixtures/task_completed.json");
const MESSAGE_CREATED: &str = include_str!("../tests/fixtures/message_created.json");
const SESSION_INPUT_REQUESTED: &str =
    include_str!("../tests/fixtures/session_input_requested.json");
const WEBHOOK_TESTED: &str = include_str!("../tests/fixtures/webhook_tested.json");
const WEBHOOK_VERIFICATION: &str = include_str!("../tests/fixtures/webhook_verification.json");

/// When the fixtures were signed, and the host's time then.
const TIMESTAMP: &str = "1767225600";
const NOW: &str = "2026-01-01T00:00:00Z";

/// The test secret the fixtures are signed with.
fn secret() -> String {
    signed()["secret"].as_str().unwrap().to_owned()
}

fn signed() -> Value {
    serde_json::from_str(SIGNED).unwrap()
}

/// The `webhook-id` and `webhook-signature` of fixture `file`.
fn headers_of(file: &str) -> (String, String) {
    let signed = signed();
    let delivery = signed["deliveries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|delivery| delivery["file"] == file)
        .unwrap();
    (
        delivery["webhook-id"].as_str().unwrap().to_owned(),
        delivery["webhook-signature"].as_str().unwrap().to_owned(),
    )
}

/// `v1,` and the base64 HMAC-SHA256 of `id.timestamp.body` under `key`.
fn signature(key: &[u8], id: &str, timestamp: &str, body: &str) -> String {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).unwrap();
    mac.update(format!("{id}.{timestamp}.{body}").as_bytes());
    format!("v1,{}", STANDARD.encode(mac.finalize().into_bytes()))
}

/// The key of the test secret.
fn key() -> Vec<u8> {
    STANDARD
        .decode(secret().strip_prefix("whsec_").unwrap())
        .unwrap()
}

/// A request with `headers` and `body` to a registration whose secret is
/// `secret`, at `now`.
fn delivery(headers: &[(&str, &str)], body: &str, secret: &str, now: &str) -> HandleInput {
    HandleInput {
        abi_version: 1,
        registration_id: "r1".into(),
        request: Request {
            method: "POST".into(),
            path: "/".into(),
            headers: headers
                .iter()
                .map(|(name, value)| (name.to_ascii_lowercase(), vec![(*value).to_owned()]))
                .collect(),
            body: body.as_bytes().to_vec(),
            ..Request::default()
        },
        inputs: json!({ "secret": secret }).as_object().cloned().unwrap(),
        now: now.into(),
    }
}

/// Fixture `file`, whose bytes are `body`, with its signed headers.
fn fixture(file: &str, body: &str) -> Output {
    let (id, signed) = headers_of(file);
    handle(&delivery(
        &[
            ("webhook-id", &id),
            ("webhook-timestamp", TIMESTAMP),
            ("webhook-signature", &signed),
        ],
        body,
        &secret(),
        NOW,
    ))
}

/// `body` signed now with the test secret, under `webhook-id` `id`.
fn send(id: &str, body: &str) -> Output {
    let signed = signature(&key(), id, TIMESTAMP, body);
    handle(&delivery(
        &[
            ("webhook-id", id),
            ("webhook-timestamp", TIMESTAMP),
            ("webhook-signature", &signed),
        ],
        body,
        &secret(),
        NOW,
    ))
}

/// The single event of an accepted request, which the manifest must declare.
fn one(output: Output) -> EventOut {
    assert!(output.accept, "{output:?}");
    assert_eq!(output.reason, "");
    let [event] = <[EventOut; 1]>::try_from(output.events).unwrap();
    assert!(
        manifest().events.iter().any(|e| e.name == event.name),
        "{} is not in the manifest",
        event.name
    );
    // Only the name, the body and the key.
    event
}

fn ignored(output: &Output, reason: &str) {
    assert!(output.accept, "{output:?}");
    assert_eq!(output.reason, reason);
    assert_eq!(output.events, []);
}

fn rejected(output: &Output, reason: &str) {
    assert!(!output.accept);
    assert_eq!(output.reason, reason);
    assert_eq!(output.events, []);
}

#[test]
fn declares_its_secret_and_agentrqs_event_types() {
    let manifest = manifest();
    assert_eq!(manifest.name, "agentrq");
    assert_eq!(manifest.version, "1.1.0");
    assert!(manifest.icon.starts_with("data:image/svg+xml;base64,"));
    let inputs: Vec<_> = manifest
        .inputs
        .iter()
        .map(|i| (i.name.as_str(), i.secret, i.required))
        .collect();
    assert_eq!(inputs, [("secret", true, true)]);
    let events: Vec<_> = manifest.events.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(
        events,
        [
            "task.created",
            "task.updated",
            "task.completed",
            "task.approved",
            "task.rejected",
            "task.title_updated",
            "task.allow_all_commands_toggled",
            "task.blockers_updated",
            "task.forked",
            "task.scheduled_run_created",
            "task.deleted",
            "message.created",
            "message.updated",
            "workspace.updated",
            "workspace.id_reset",
            "workspace.forked",
            "workspace.merged",
            "workspace.shared",
            "workspace.deleted",
            "workspace.site_shared",
            "workspace.site_unshared",
            "workspace.git_sync_updated",
            "workspace.git_sync_pushed",
            "pano.created",
            "pano.updated",
            "pano.commented",
            "pano.file_attached",
            "pano.linked",
            "pano.deleted",
            "skill.enabled",
            "skill.disabled",
            "preset.created",
            "preset.updated",
            "preset.deleted",
            "session.created",
            "session.started",
            "session.resumed",
            "session.refused",
            "session.input_requested",
            "session.killed",
            "session.ended",
            "webhook.tested",
        ]
    );
    assert!(manifest.events.iter().all(|e| !e.description.is_empty()));
}

#[test]
fn declares_the_verification_handshake_the_host_answers() {
    let handshake = manifest().handshake.unwrap();
    assert_eq!(handshake.violations(), Vec::<String>::new());
    assert_eq!(
        serde_json::to_value(&handshake).unwrap(),
        json!({
            "when": {"pointer": "/type", "equals": "webhook.verification"},
            "respond": {"status": 200, "json": {"challenge": "/data/challenge"}},
        })
    );
    // What the host echoes: the challenge of AgentRQ's verification request.
    let body: Value = serde_json::from_str(WEBHOOK_VERIFICATION).unwrap();
    assert_eq!(
        body.pointer(&handshake.when.pointer),
        Some(&json!(handshake.when.equals))
    );
    let HandshakeBody::Json(fields) = handshake.respond.body else {
        panic!("a JSON answer");
    };
    assert_eq!(
        body.pointer(&fields["challenge"]),
        Some(&json!("example-challenge-4f1c2a"))
    );
}

#[test]
fn hook_json_describes_this_intake() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}

#[test]
fn the_icon_is_safe() {
    let svg = include_str!("../icon.svg");
    assert!(svg.starts_with("<svg xmlns=\"http://www.w3.org/2000/svg\""));
    for bad in ["<script", " href", "url(", " on", "<style"] {
        assert!(!svg.contains(bad), "{bad}");
    }
}

#[test]
fn every_signed_fixture_writes_its_type_with_the_body_as_sent() {
    for (file, body, name) in [
        ("task_created.json", TASK_CREATED, "task.created"),
        ("task_completed.json", TASK_COMPLETED, "task.completed"),
        ("message_created.json", MESSAGE_CREATED, "message.created"),
        (
            "session_input_requested.json",
            SESSION_INPUT_REQUESTED,
            "session.input_requested",
        ),
        ("webhook_tested.json", WEBHOOK_TESTED, "webhook.tested"),
    ] {
        let (id, _) = headers_of(file);
        assert_eq!(
            one(fixture(file, body)),
            EventOut {
                name: name.into(),
                dedup_key: id,
                payload: serde_json::from_str(body).unwrap(),
            },
            "{file}"
        );
    }
}

#[test]
fn a_completed_task_carries_what_a_workflow_finds_its_pr_by() {
    let event = one(fixture("task_completed.json", TASK_COMPLETED));
    let data = &event.payload["data"];
    assert_eq!(data["workspaceId"], "0exampleWs1");
    assert_eq!(data["resourceId"], "0exampleTk1");
    assert_eq!(data["task"]["id"], "0exampleTk1");
    assert_eq!(data["task"]["status"], "completed");
    // The task is under `task`, not `data` itself.
    assert_eq!(data.get("id"), None);
}

#[test]
fn a_delivery_holds_its_resource_under_the_resources_kind() {
    for (file, body, key) in [
        ("task_created.json", TASK_CREATED, "task"),
        ("task_completed.json", TASK_COMPLETED, "task"),
        ("message_created.json", MESSAGE_CREATED, "message"),
        (
            "session_input_requested.json",
            SESSION_INPUT_REQUESTED,
            "session",
        ),
    ] {
        let data = one(fixture(file, body)).payload["data"].take();
        assert!(data["resourceId"].is_string(), "{file}");
        assert_eq!(data[key]["id"], data["resourceId"], "{file}");
    }
}

#[test]
fn takes_either_signature_while_a_secret_rotates() {
    let (id, signatures) = headers_of("task_completed.json");
    let [old, new] = <[&str; 2]>::try_from(signatures.split(' ').collect::<Vec<_>>()).unwrap();
    let old_secret = signed()["oldSecret"].as_str().unwrap().to_owned();
    for (secret, signature) in [
        (old_secret.as_str(), signatures.as_str()),
        (old_secret.as_str(), old),
        (&secret(), signatures.as_str()),
        (&secret(), new),
    ] {
        let headers = [
            ("webhook-id", id.as_str()),
            ("webhook-timestamp", TIMESTAMP),
            ("webhook-signature", signature),
        ];
        let event = one(handle(&delivery(&headers, TASK_COMPLETED, secret, NOW)));
        assert_eq!(event.name, "task.completed");
    }
    let headers = [
        ("webhook-id", id.as_str()),
        ("webhook-timestamp", TIMESTAMP),
        ("webhook-signature", old),
    ];
    rejected(
        &handle(&delivery(&headers, TASK_COMPLETED, &secret(), NOW)),
        "webhook-signature does not match the signing secret",
    );
}

#[test]
fn takes_the_standard_webhooks_specifications_own_vector() {
    // `test_sign_function` of the specification's libraries: a `whsec_`
    // secret. Its body is no AgentRQ event, so nothing is written.
    let headers = [
        ("webhook-id", "msg_p5jXN8AQM9LWM0D4loKWxJek"),
        ("webhook-timestamp", "1614265330"),
        (
            "webhook-signature",
            "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=",
        ),
    ];
    ignored(
        &handle(&delivery(
            &headers,
            r#"{"test": 2432232314}"#,
            "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw",
            "2021-02-25T15:02:10Z",
        )),
        "the body's type is not an AgentRQ event the intake writes",
    );
}

#[test]
fn a_secret_without_its_whsec_prefix_still_checks() {
    let (id, signed) = headers_of("task_created.json");
    let bare = secret().strip_prefix("whsec_").unwrap().to_owned();
    let headers = [
        ("webhook-id", id.as_str()),
        ("webhook-timestamp", TIMESTAMP),
        ("webhook-signature", signed.as_str()),
    ];
    let event = one(handle(&delivery(&headers, TASK_CREATED, &bare, NOW)));
    assert_eq!(event.name, "task.created");
}

#[test]
fn refuses_what_is_not_signed_right_or_is_old() {
    let (id, signed) = headers_of("task_created.json");
    let with = |headers: &[(&str, &str)], secret: &str, now: &str| {
        handle(&delivery(headers, TASK_CREATED, secret, now))
    };
    let all = [
        ("webhook-id", id.as_str()),
        ("webhook-timestamp", TIMESTAMP),
        ("webhook-signature", signed.as_str()),
    ];
    let secret = secret();
    let other = format!("whsec_{}", STANDARD.encode("another key"));
    for (output, reason) in [
        (with(&all, "", NOW), "the signing secret is empty"),
        (
            with(&all, "whsec_!!", NOW),
            "the signing secret is not whsec_ and base64",
        ),
        (
            with(&all[..2], &secret, NOW),
            "webhook-signature is missing",
        ),
        (with(&all[1..], &secret, NOW), "webhook-id is missing"),
        (
            with(&[all[0], all[2]], &secret, NOW),
            "webhook-timestamp is missing",
        ),
        (
            with(
                &[all[0], ("webhook-timestamp", "soon"), all[2]],
                &secret,
                NOW,
            ),
            "webhook-timestamp is not a Unix time",
        ),
        (
            with(&all, &secret, ""),
            "the host gave no time to check webhook-timestamp",
        ),
        (
            with(&all, &secret, "2026-01-01T00:05:01Z"),
            "webhook-timestamp is more than 5 minutes from now",
        ),
        (
            with(&all, &secret, "2025-12-31T23:54:59Z"),
            "webhook-timestamp is more than 5 minutes from now",
        ),
        (
            with(&all, &other, NOW),
            "webhook-signature does not match the signing secret",
        ),
        (
            with(
                &[all[0], all[1], ("webhook-signature", "v2,abc")],
                &secret,
                NOW,
            ),
            "webhook-signature does not match the signing secret",
        ),
        (
            with(&[("webhook-id", "msg_other"), all[1], all[2]], &secret, NOW),
            "webhook-signature does not match the signing secret",
        ),
    ] {
        rejected(&output, reason);
    }
    // Five minutes either way is still in time.
    for now in ["2026-01-01T00:05:00Z", "2025-12-31T23:55:00Z"] {
        assert!(with(&all, &secret, now).accept, "{now}");
    }
}

#[test]
fn refuses_a_changed_body() {
    let (id, signed) = headers_of("task_created.json");
    let headers = [
        ("webhook-id", id.as_str()),
        ("webhook-timestamp", TIMESTAMP),
        ("webhook-signature", signed.as_str()),
    ];
    let changed = TASK_CREATED.replace("notstarted", "completed");
    rejected(
        &handle(&delivery(&headers, &changed, &secret(), NOW)),
        "webhook-signature does not match the signing secret",
    );
}

#[test]
fn refuses_a_signed_body_that_is_not_json() {
    rejected(&send("msg_1", "nope"), "the body is not JSON");
}

#[test]
fn a_verification_reaching_the_intake_writes_nothing() {
    ignored(
        &fixture("webhook_verification.json", WEBHOOK_VERIFICATION),
        "webhook.verification is the host's handshake",
    );
}

#[test]
fn event_names_are_agentrqs_types_in_snake_case() {
    let renamed = [
        ("task.titleUpdated", "task.title_updated"),
        (
            "task.allowAllCommandsToggled",
            "task.allow_all_commands_toggled",
        ),
        ("task.blockersUpdated", "task.blockers_updated"),
        ("task.scheduledRunCreated", "task.scheduled_run_created"),
        ("workspace.idReset", "workspace.id_reset"),
        ("workspace.siteShared", "workspace.site_shared"),
        ("workspace.siteUnshared", "workspace.site_unshared"),
        ("workspace.gitSyncUpdated", "workspace.git_sync_updated"),
        ("workspace.gitSyncPushed", "workspace.git_sync_pushed"),
        ("pano.fileAttached", "pano.file_attached"),
        ("session.inputRequested", "session.input_requested"),
    ];
    for (kind, _) in TYPES {
        let name = event_name(kind);
        let expected = renamed
            .iter()
            .find(|(camel, _)| *camel == kind)
            .map_or(kind, |(_, snake)| snake);
        assert_eq!(name, expected, "{kind}");
        assert!(hook_file::is_event_name(&name), "{name}");
    }
    // Each renamed type is one of AgentRQ's, and the only ones with capitals.
    for (camel, _) in renamed {
        assert!(TYPES.iter().any(|(kind, _)| *kind == camel), "{camel}");
    }
    let capitalised = TYPES
        .iter()
        .filter(|(kind, _)| kind.chars().any(|c| c.is_ascii_uppercase()))
        .count();
    assert_eq!(capitalised, renamed.len());
}

#[test]
fn every_type_is_written_under_its_event_name_with_the_body_as_sent() {
    for (kind, _) in TYPES {
        let body = json!({"type": kind, "timestamp": "2026-01-01T00:00:00Z", "data": {}});
        let event = one(send("msg_each", &body.to_string()));
        assert_eq!((event.name, event.payload), (event_name(kind), body));
        assert_eq!(event.dedup_key, "msg_each");
    }
}

#[test]
fn other_or_missing_types_write_nothing() {
    for body in [
        r#"{"type": "task.archived", "data": {}}"#,
        r#"{"type": "Task.Created", "data": {}}"#,
        // The event name is not a type AgentRQ sends.
        r#"{"type": "task.title_updated", "data": {}}"#,
        r#"{"type": 1, "data": {}}"#,
        r#"{"data": {}}"#,
        "[]",
    ] {
        ignored(
            &send("msg_other", body),
            "the body's type is not an AgentRQ event the intake writes",
        );
    }
}

#[test]
fn retries_keep_the_dedup_key_of_their_webhook_id() {
    let first = one(send("msg_retry", TASK_COMPLETED));
    let again = one(send("msg_retry", TASK_COMPLETED));
    assert_eq!(first.dedup_key, "msg_retry");
    assert_eq!(first, again);
}
