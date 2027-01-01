// Copyright 2027 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The events in `fixtures/` are the sample payloads of Notion's
//! documentation, as they are
//! (<https://developers.notion.com/reference/webhooks-events-delivery>,
//! Sample event payloads). `verification.json` is its verification request
//! (<https://developers.notion.com/reference/webhooks>), minified as the
//! page's sample code signs it, with a made-up token: the page's own looks
//! real enough for GitHub to refuse it in a push.
//!
//! The signatures were computed apart from the intake, with Python:
//! `"sha256=" + hmac.new(TOKEN, body, hashlib.sha256).hexdigest()`. The same
//! line gives the page's sample signature for its sample token and body.

use mesher_intake_sdk::{Request, hmac_sha256_hex};
use serde_json::json;

use super::*;

/// A made-up verification token.
const TOKEN: &str = "secret_not-a-real-token";

/// The `X-Notion-Signature` of `verification.json` under [`TOKEN`].
const VERIFICATION_SIGNATURE: &str =
    "sha256=d3eb1fa28bc2cf940250d080677a9c2c17cc9240ad2c07ea714145fdf4b351c5";

const VERIFICATION: &str = include_str!("../fixtures/verification.json");
const PAGE_CREATED: &str = include_str!("../fixtures/page.created.json");
const PROPERTIES_UPDATED: &str = include_str!("../fixtures/page.properties_updated.json");
const SCHEMA_UPDATED: &str = include_str!("../fixtures/data_source.schema_updated.json");
const COMMENT_CREATED: &str = include_str!("../fixtures/comment.created.json");

const WRONG: &str = "X-Notion-Signature does not match the verification token";

/// A request with `body` and, when given, the `X-Notion-Signature`
/// `signature`, to a registration whose verification token is `token`.
fn request(body: &str, signature: Option<&str>, token: &str) -> Output {
    handle(&HandleInput {
        abi_version: 1,
        registration_id: "r1".into(),
        request: Request {
            method: "POST".into(),
            path: "/".into(),
            headers: signature
                .map(|value| ("x-notion-signature".to_owned(), vec![value.to_owned()]))
                .into_iter()
                .collect(),
            body: body.as_bytes().to_vec(),
            ..Request::default()
        },
        inputs: json!({ "verificationToken": token })
            .as_object()
            .cloned()
            .unwrap(),
        now: String::new(),
    })
}

/// The `X-Notion-Signature` of `body` under `token`.
fn sign(token: &str, body: &str) -> String {
    format!(
        "sha256={}",
        hmac_sha256_hex(token.as_bytes(), body.as_bytes())
    )
}

/// `body` signed with the registration's token.
fn send(body: &str) -> Output {
    request(body, Some(&sign(TOKEN, body)), TOKEN)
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
fn the_manifest_declares_its_token_and_notions_events() {
    let manifest = manifest();
    assert_eq!(manifest.name, "notion");
    assert!(manifest.icon.starts_with("data:image/svg+xml;base64,"));
    // Not `from_provider`: a host does not run an intake whose provider's
    // secret is not set yet, and this one must run to show the token.
    let inputs: Vec<_> = manifest
        .inputs
        .iter()
        .map(|i| (i.name.as_str(), i.secret, i.required, i.from_provider))
        .collect();
    assert_eq!(inputs, [("verificationToken", true, true, false)]);
    // How many event types of each kind Notion's list has.
    for (kind, count) in [
        ("page", 10),
        ("database", 6),
        ("data_source", 6),
        ("comment", 3),
        ("view", 3),
        ("file_upload", 4),
    ] {
        let declared = manifest
            .events
            .iter()
            .filter(|event| event.name.split_once('.').unwrap().0 == kind)
            .count();
        assert_eq!(declared, count, "{kind}");
    }
    assert_eq!(manifest.events.len(), 32);
}

#[test]
fn notions_samples_write_their_events_with_the_body_as_sent() {
    for (body, signature, name, id) in [
        (
            PAGE_CREATED,
            "sha256=1a93a958c0fe3c23a3ebd45ddc2cb339f4ccd01f930ff753f93c28c3da57a19a",
            "page.created",
            "367cba44-b6f3-4c92-81e7-6a2e9659efd4",
        ),
        (
            PROPERTIES_UPDATED,
            "sha256=41cea7a1dc38edf68bd5f529399e97b2e8c4a75ba1014f2e5cbc546d70307f89",
            "page.properties_updated",
            "1782edd6-a853-4d4a-b02c-9c8c16f28e53",
        ),
        (
            SCHEMA_UPDATED,
            "sha256=cf0083e16aff068e00c5b5a14f2757b9fa3809c7c2ac848760531c68083c9465",
            "data_source.schema_updated",
            "5496f509-6988-4bab-b6a9-bdce0b720ca0",
        ),
        (
            COMMENT_CREATED,
            "sha256=81a7c37b4fd4c1b34e3cbe1a83a248e70f04ff9f29ef127f135bb89998bbdab8",
            "comment.created",
            "c6780f24-10b7-4f42-a6fd-230b6cf7ad69",
        ),
    ] {
        assert_eq!(
            one(request(body, Some(signature), TOKEN)),
            EventOut {
                name: name.into(),
                dedup_key: id.into(),
                payload: serde_json::from_str(body).unwrap(),
            }
        );
    }
}

#[test]
fn every_event_type_of_notions_list_is_written_under_its_own_name() {
    for (name, _) in EVENTS {
        assert_eq!(
            one(send(&with(PAGE_CREATED, "type", json!(name)))).name,
            name
        );
    }
}

#[test]
fn a_retry_has_the_key_of_the_first_attempt() {
    let retry = with(PAGE_CREATED, "attempt_number", json!(2));
    assert_eq!(
        one(send(&retry)).dedup_key,
        one(send(PAGE_CREATED)).dedup_key
    );
}

#[test]
fn a_type_the_intake_does_not_know_writes_nothing() {
    for kind in [json!("page.archived"), json!(7), Value::Null] {
        assert_eq!(
            send(&with(PAGE_CREATED, "type", kind)),
            Output::ignore("the body's type is not a Notion event the intake knows")
        );
    }
}

#[test]
fn a_verification_request_is_refused_with_its_token_in_the_reason() {
    let want = Output::reject(format!(
        "Notion's verification token is {TOKEN}: paste it in Notion's Verify dialog and as this intake's verification token"
    ));
    // Signed with the token it brings, which the intake does not have yet, or
    // not signed at all.
    for signature in [Some(VERIFICATION_SIGNATURE), None] {
        assert_eq!(request(VERIFICATION, signature, "placeholder"), want);
    }
    assert_eq!(request(VERIFICATION, None, ""), want);
}

#[test]
fn the_longest_token_fits_a_hosts_reason() {
    let body = |token: &str| json!({ "verification_token": token }).to_string();
    let longest = format!("secret_{}", "a".repeat(MAX_TOKEN - 7));
    let reason = request(&body(&longest), None, "placeholder").reason;
    assert!(reason.contains(&longest) && reason.len() <= 512, "{reason}");
    assert_eq!(
        request(&body(&format!("{longest}a")), None, "placeholder"),
        Output::reject(WRONG)
    );
}

#[test]
fn a_token_unlike_notions_is_not_repeated() {
    for body in [
        json!({ "verification_token": "visit https://example.com" }),
        json!({ "verification_token": "secret_a b" }),
        json!({ "verification_token": "secret_a\nb" }),
        json!({ "verification_token": "secret_\u{202e}a" }),
        json!({ "verification_token": "" }),
        json!({ "verification_token": 7 }),
        json!(["verification_token"]),
        // An event, not a verification request.
        json!({ "verification_token": TOKEN, "type": "page.created" }),
    ] {
        assert_eq!(
            request(&body.to_string(), None, "placeholder"),
            Output::reject(WRONG),
            "{body}"
        );
    }
}

#[test]
fn a_verification_request_signed_with_the_intakes_token_writes_nothing() {
    // The signature Notion publishes for its sample token and body.
    assert_eq!(
        request(VERIFICATION, Some(VERIFICATION_SIGNATURE), TOKEN),
        Output::ignore("the verification request, signed with this intake's token")
    );
}

#[test]
fn a_wrong_signature_is_refused() {
    let right = sign(TOKEN, PAGE_CREATED);
    for signature in [
        None,
        Some(""),
        Some("sha256="),
        // Without its scheme, under another token, of another body.
        Some(&right[7..]),
        Some(&sign("secret_other", PAGE_CREATED)),
        Some(&sign(TOKEN, COMMENT_CREATED)),
    ] {
        assert_eq!(
            request(PAGE_CREATED, signature, TOKEN),
            Output::reject(WRONG)
        );
    }
    // An empty token signs nothing.
    assert_eq!(
        request(PAGE_CREATED, Some(&sign("", PAGE_CREATED)), ""),
        Output::reject(WRONG)
    );
    // Nor does a body that is not JSON say more than that.
    assert_eq!(request("not json", None, TOKEN), Output::reject(WRONG));
}

#[test]
fn a_signed_body_that_is_not_json_is_refused() {
    assert_eq!(send("not json"), Output::reject("the body is not JSON"));
}
