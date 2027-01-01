// Copyright 2027 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The fixtures are from Zoho's article on the signature,
//! <https://help.zoho.com/portal/en/kb/projects/settings-in-zoho-projects/automation/project-automation/articles/webhook-security-hmac-signature>:
//! - `signature-sample.txt`: the payload of its sample, with its two opening
//!   braces, which the sample's signature is of. Its key is [`KEY`].
//! - `delivery.txt`: the raw content of the delivery it shows a picture of
//!   (81 bytes, `application/x-www-form-urlencoded`). The key of the
//!   signature in the picture is not given, so [`DELIVERY_SIGNATURE`] is
//!   computed here, with Python's `hmac`, under [`KEY`].

use std::collections::BTreeMap;

use mesher_intake_sdk::Request;
use serde_json::{Value, json};

use super::*;

/// The key of the article's sample.
const KEY: &str = "thisisthesamplekeyfortestingpurposes";
const SAMPLE: &str = include_str!("../fixtures/signature-sample.txt");
/// The article's signature of [`SAMPLE`].
const SAMPLE_SIGNATURE: &str = "drbSrM4H816RYKpZiRBLddUa0yHaTrwjtY04sIZFZus=";
const DELIVERY: &str = include_str!("../fixtures/delivery.txt");
const DELIVERY_SIGNATURE: &str = "WUnNbwPTf3O337up64j7jO4RztY7w5P/9pITM8lQClM=";

/// The signature of `body` under `key`.
fn signature(key: &str, body: &str) -> String {
    let mac = Hmac::<Sha256>::new_from_slice(key.as_bytes()).unwrap();
    STANDARD.encode(mac.chain_update(body).finalize().into_bytes())
}

/// A delivery of `body` for the query `event`, with `signature`, to a
/// registration with the key [`KEY`].
fn delivery(signature: Option<&str>, event: Option<&str>, body: &str) -> HandleInput {
    HandleInput {
        abi_version: 1,
        registration_id: "r1".into(),
        request: Request {
            method: "POST".into(),
            path: "/".into(),
            query: event
                .map(|event| ("event".to_owned(), vec![event.to_owned()]))
                .into_iter()
                .collect::<BTreeMap<_, _>>(),
            headers: signature
                .map(|sent| ("x-zp-webhook-signature".to_owned(), vec![sent.to_owned()]))
                .into_iter()
                .collect(),
            body: body.as_bytes().to_vec(),
        },
        inputs: [("hmacKey".to_owned(), json!(KEY))].into_iter().collect(),
        now: String::new(),
    }
}

/// `body` for `event`, signed as Zoho Projects signs it.
fn delivered(event: &str, body: &str) -> Output {
    handle(&delivery(Some(&signature(KEY, body)), Some(event), body))
}

fn rejected(output: &Output, reason: &str) {
    assert!(!output.accept);
    assert_eq!(output.reason, reason);
    assert_eq!(output.events, []);
}

#[test]
fn declares_a_required_secret_key_and_its_events() {
    let manifest = manifest();
    assert_eq!(manifest.name, "zoho-projects");
    assert!(manifest.icon.starts_with("data:image/svg+xml;base64,"));
    let inputs: Vec<_> = manifest
        .inputs
        .iter()
        .map(|i| (i.name.as_str(), i.secret, i.required))
        .collect();
    assert_eq!(inputs, [("hmacKey", true, true)]);
    let events: Vec<_> = manifest.events.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(
        events,
        [
            "task.created",
            "task.updated",
            "task.completed",
            "task.deleted",
            "issue.created",
            "issue.updated",
            "issue.closed",
            "phase.created",
            "phase.updated",
            "phase.deleted",
            "project.created",
            "project.updated",
            "project.deleted",
            "comment.created",
        ]
    );
}

#[test]
fn hook_json_describes_this_intake() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}

#[test]
fn the_readme_names_the_header_and_each_url() {
    let readme = include_str!("../README.md");
    assert!(readme.contains(SIGNATURE_HEADER));
    for (name, _) in EVENTS {
        assert!(readme.contains(&format!("&event={name}`")), "{name}");
    }
}

#[test]
fn the_sample_of_zohos_docs_is_signed() {
    assert!(signed(KEY.as_bytes(), SAMPLE.as_bytes(), SAMPLE_SIGNATURE));
    // One brace less, and it is another body.
    let mended = SAMPLE.strip_prefix('{').unwrap();
    assert!(!signed(KEY.as_bytes(), mended.as_bytes(), SAMPLE_SIGNATURE));
}

#[test]
fn a_form_encoded_delivery_is_one_event_with_the_body_as_sent() {
    assert_eq!(
        handle(&delivery(
            Some(DELIVERY_SIGNATURE),
            Some("task.created"),
            DELIVERY,
        )),
        Output::accept(vec![EventOut {
            name: "task.created".into(),
            dedup_key: String::new(),
            payload: Value::String(DELIVERY.into()),
        }])
    );
}

#[test]
fn a_json_body_is_the_payload() {
    let body = r#"{"key": "ZP-I7", "title": "Tap leaks"}"#;
    let output = delivered("issue.closed", body);
    assert_eq!(output.events[0].name, "issue.closed");
    assert_eq!(
        output.events[0].payload,
        json!({"key": "ZP-I7", "title": "Tap leaks"})
    );
}

#[test]
fn each_event_is_the_one_its_url_names() {
    for (name, _) in EVENTS {
        let output = delivered(name, DELIVERY);
        assert!(output.accept, "{output:?}");
        let names: Vec<_> = output.events.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, [name]);
    }
}

#[test]
fn needs_one_of_its_events_in_the_url() {
    for event in [None, Some(""), Some("issue.deleted"), Some("Task.Created")] {
        rejected(
            &handle(&delivery(Some(DELIVERY_SIGNATURE), event, DELIVERY)),
            NO_EVENT,
        );
    }
}

#[test]
fn refuses_an_empty_body() {
    rejected(&delivered("task.created", ""), NO_BODY);
}

#[test]
fn refuses_a_wrong_signature_or_none_before_anything_else() {
    let other_key = signature("another key, long enough", DELIVERY);
    let hex = "5949cd6f03d37f73b7dfbba9eb88fb8cee11ced63bc393fff6921333c9500a53";
    for sent in [
        None,
        Some(""),
        Some("not base64!"),
        Some(SAMPLE_SIGNATURE),
        Some(&other_key),
        Some(hex),
        // The right one, cut short.
        Some("WUnNbwPTf3O337up64j7jA=="),
    ] {
        rejected(&handle(&delivery(sent, None, DELIVERY)), NOT_SIGNED);
    }
}

#[test]
fn an_empty_or_missing_key_never_matches() {
    let unkeyed = signature("", DELIVERY);
    for sent in [None, Some(unkeyed.as_str())] {
        let mut input = delivery(sent, Some("task.created"), DELIVERY);
        input.inputs.insert("hmacKey".into(), json!(""));
        rejected(&handle(&input), NOT_SIGNED);
        input.inputs.remove("hmacKey");
        rejected(&handle(&input), NOT_SIGNED);
    }
}
