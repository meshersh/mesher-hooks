// Copyright 2027 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The bodies in `fixtures/` are the payload examples of Plane's
//! documentation (<https://developers.plane.so/dev-tools/intro-webhooks>,
//! Payload examples), as they are. `workitem.updated.json` holds
//! `WebhookScope.ScopeChoices.WORK_ITEM_UPDATED` as its `event`, there too.
//!
//! Their signatures were computed apart from the intake, with the Python of
//! the same page:
//! `hmac.new(b"plane_wh_test", body, hashlib.sha256).hexdigest()`.

use mesher_intake_sdk::{Request, hmac_sha256_hex};
use serde_json::json;

use super::*;

const SECRET: &str = "plane_wh_test";

const WORKITEM_UPDATED: &str = include_str!("../fixtures/workitem.updated.json");
const COMMENT_CREATED: &str = include_str!("../fixtures/workitem.comment.created.json");
const LINK_CREATED: &str = include_str!("../fixtures/workitem.link.created.json");

const UNKNOWN: &str = "neither the body's event nor X-Plane-Event is one the intake knows";

/// A request with `headers` and `body` to a registration whose secret key
/// is `secret`.
fn request(headers: &[(&str, &str)], body: &str, secret: &str) -> Output {
    handle(&HandleInput {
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
        now: String::new(),
    })
}

/// `body` signed by Plane, with `event` as its `X-Plane-Event`.
fn send(event: &str, body: &str) -> Output {
    let signature = hmac_sha256_hex(SECRET.as_bytes(), body.as_bytes());
    request(
        &[("X-Plane-Signature", &signature), ("X-Plane-Event", event)],
        body,
        SECRET,
    )
}

/// The single event of an accepted request, which the manifest declares.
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

/// `body` with its top-level `key` set to `value`.
fn with(body: &str, key: &str, value: Value) -> String {
    let mut json: Value = serde_json::from_str(body).unwrap();
    json[key] = value;
    json.to_string()
}

#[test]
fn hook_json_describes_this_intake() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}

#[test]
fn the_manifest_declares_its_secret_and_planes_events() {
    let manifest = manifest();
    assert_eq!(manifest.name, "plane");
    assert!(manifest.icon.starts_with("data:image/svg+xml;base64,"));
    let inputs: Vec<_> = manifest
        .inputs
        .iter()
        .map(|i| (i.name.as_str(), i.secret, i.required, i.from_provider))
        .collect();
    assert_eq!(inputs, [("secret", true, true, true)]);
    // How many events of each kind Plane's event reference lists.
    for (kind, count) in [
        ("project", 4),
        ("cycle", 4),
        ("module", 4),
        ("milestone", 3),
        ("page", 4),
        ("page.comment", 3),
        ("workitem", 4),
        ("workitem.comment", 3),
        ("workitem.link", 3),
        ("workitem.vote", 2),
        ("workitem.attachment", 3),
        ("workitem.relation", 2),
        ("workitem.dependency", 2),
        ("workitem.page_link", 2),
    ] {
        let declared = manifest
            .events
            .iter()
            .filter(|event| event.name.rsplit_once('.').unwrap().0 == kind)
            .count();
        assert_eq!(declared, count, "{kind}");
    }
    assert_eq!(manifest.events.len(), 43);
}

#[test]
fn planes_examples_write_their_events_with_the_body_as_sent() {
    for (body, header, signature, name, id) in [
        (
            WORKITEM_UPDATED,
            "workitem.updated",
            "d025f3af41633351abaa3c79721d0d8c3859789439f134815080b8baea44746b",
            "workitem.updated",
            "9d508cd9-36c2-44a5-928d-7ee2f2a3b8a8",
        ),
        (
            COMMENT_CREATED,
            "workitem.comment.created",
            "bc5eb2ffa964154796bf063e53631105da11778f9a32160b5c7a79e797747624",
            "workitem.comment.created",
            "0afa042d-92a9-4326-bdca-5ff5490dbf09",
        ),
        (
            LINK_CREATED,
            "workitem.link.created",
            "fa4c96dd66b05400b9344bd8e78fbbab6ad0f274a3eea677f83c4a324be74629",
            "workitem.link.created",
            "7b3c1e2a-8f94-4b12-a781-2c5e9d4f6a03",
        ),
    ] {
        let headers = [("X-Plane-Signature", signature), ("X-Plane-Event", header)];
        assert_eq!(
            one(request(&headers, body, SECRET)),
            EventOut {
                name: name.into(),
                dedup_key: id.into(),
                payload: serde_json::from_str(body).unwrap(),
            }
        );
    }
}

#[test]
fn every_event_of_planes_list_is_written_under_its_own_name() {
    for (name, _) in EVENTS {
        let body = with(COMMENT_CREATED, "event", json!(name));
        assert_eq!(one(send(name, &body)).name, name);
    }
}

#[test]
fn a_known_event_in_the_signed_body_goes_before_the_header() {
    assert_eq!(
        one(send("workitem.deleted", COMMENT_CREATED)).name,
        "workitem.comment.created"
    );
}

#[test]
fn the_name_in_planes_example_of_an_update_is_a_work_item_updated() {
    // Whatever the header holds: Plane does not say that it differs.
    for header in ["", UPDATED_IN_EXAMPLE, "workitem.deleted"] {
        assert_eq!(
            one(send(header, WORKITEM_UPDATED)).name,
            "workitem.updated",
            "{header}"
        );
    }
}

#[test]
fn an_unknown_event_in_the_body_is_named_by_the_header() {
    let body = with(COMMENT_CREATED, "event", json!("WebhookScope.other"));
    assert_eq!(one(send("cycle.updated", &body)).name, "cycle.updated");
}

#[test]
fn without_a_known_event_anywhere_nothing_is_written() {
    for event in [json!("workitem.moved"), json!(7), Value::Null] {
        let body = with(COMMENT_CREATED, "event", event);
        assert_eq!(send("", &body), Output::ignore(UNKNOWN));
        // No X-Plane-Event at all.
        let signature = hmac_sha256_hex(SECRET.as_bytes(), body.as_bytes());
        assert_eq!(
            request(&[("X-Plane-Signature", &signature)], &body, SECRET),
            Output::ignore(UNKNOWN)
        );
    }
}

#[test]
fn a_retry_has_the_key_of_the_first_attempt() {
    // Each attempt has its own `delivery_id`, never its own `event_id`.
    let retry = with(LINK_CREATED, "delivery_id", json!("another"));
    let first = one(send("workitem.link.created", LINK_CREATED));
    assert_eq!(
        one(send("workitem.link.created", &retry)).dedup_key,
        first.dedup_key
    );
    let without = with(LINK_CREATED, "event_id", Value::Null);
    assert_eq!(
        one(send("workitem.link.created", &without)).dedup_key,
        "",
        "no key rather than one that every such delivery shares"
    );
}

#[test]
fn a_deprecated_v1_delivery_writes_nothing() {
    let v1 = r#"{"event":"issue","action":"create","webhook_id":"w","workspace_id":"s","data":{}}"#;
    let ignored = Output::ignore("not a v2 delivery: recreate the deprecated webhook in Plane");
    assert_eq!(send("issue", v1), ignored);
    // Not even under a name both versions have.
    let other = with(COMMENT_CREATED, "version", json!("v1"));
    assert_eq!(send("workitem.comment.created", &other), ignored);
    assert_eq!(send("workitem.comment.created", "[]"), ignored);
}

#[test]
fn the_signature_is_checked_before_anything_else() {
    let wrong = Output::reject("X-Plane-Signature does not match the webhook's secret key");
    let right = hmac_sha256_hex(SECRET.as_bytes(), COMMENT_CREATED.as_bytes());
    for signature in [
        "",
        &right[1..],
        &format!("sha256={right}"),
        &hmac_sha256_hex(b"plane_wh_other", COMMENT_CREATED.as_bytes()),
        &hmac_sha256_hex(SECRET.as_bytes(), LINK_CREATED.as_bytes()),
    ] {
        let headers = [("X-Plane-Signature", signature)];
        assert_eq!(request(&headers, COMMENT_CREATED, SECRET), wrong);
    }
    assert_eq!(request(&[], COMMENT_CREATED, SECRET), wrong);
    // An empty secret key signs nothing.
    let empty = hmac_sha256_hex(b"", COMMENT_CREATED.as_bytes());
    let headers = [("X-Plane-Signature", empty.as_str())];
    assert_eq!(request(&headers, COMMENT_CREATED, ""), wrong);
}

#[test]
fn a_signed_body_that_is_not_json_is_refused() {
    assert_eq!(
        send("workitem.created", "not json"),
        Output::reject("the body is not JSON")
    );
}
