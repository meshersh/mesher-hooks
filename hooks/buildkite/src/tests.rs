// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The fixtures are Buildkite's own examples: `ping.json` is the ping
//! event's example body
//! (<https://buildkite.com/docs/apis/webhooks/pipelines/ping-events.md>);
//! `build.finished.json` and `job.finished.json` are the build and job event
//! bodies (`event`, `build`, `pipeline`, `sender`, and `job`) filled with the
//! "Get a build" example of <https://buildkite.com/docs/apis/rest-api/builds.md>:
//! its build without `jobs` (a webhook's build has none) and
//! `job_state_counts` (only that endpoint returns it), its first job, its
//! pipeline, and the `sender` of the webhook pages' examples. The docs'
//! example signature header is not hex, so the signature vector below is
//! `printf '%s' '1619071700.{"event":"ping"}' | openssl dgst -sha256 -hmac s3cret`.

use mesher_hook_sdk::{Request, hmac_sha256_hex};
use serde_json::{Map, json};

use super::*;

const TOKEN: &str = "s3cret";

const BUILD: &str = include_str!("../fixtures/build.finished.json");
const JOB: &str = include_str!("../fixtures/job.finished.json");
const PING: &str = include_str!("../fixtures/ping.json");

/// [`TOKEN`]'s signature of `{"event":"ping"}` at [`SENT`], by openssl.
const VECTOR: &str = "1a8f545083d45bec707d089d226af7524170c17ee29c1c58e6981bee26e49227";
const SENT: &str = "1619071700";
/// [`SENT`] as RFC 3339.
const SENT_AT: &str = "2021-04-22T06:08:20Z";

/// A delivery of `body` with `headers`, at `now`, to a registration whose
/// token is `token` and with the inputs `inputs` too.
fn request(
    body: &str,
    headers: &[(&str, &str)],
    token: &str,
    now: &str,
    inputs: &[(&str, Value)],
) -> HandleInput {
    let mut all = Map::new();
    all.insert("token".into(), json!(token));
    for (name, value) in inputs {
        all.insert((*name).into(), value.clone());
    }
    let event = serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|v| v["event"].as_str().map(str::to_owned))
        .unwrap_or_default();
    let mut headers: Vec<(String, Vec<String>)> = headers
        .iter()
        .map(|(name, value)| ((*name).to_owned(), vec![(*value).to_owned()]))
        .collect();
    headers.push(("x-buildkite-event".into(), vec![event]));
    HandleInput {
        abi_version: 1,
        registration_id: "r1".into(),
        request: Request {
            method: "POST".into(),
            path: "/".into(),
            headers: headers.into_iter().collect(),
            body: body.as_bytes().to_vec(),
            ..Request::default()
        },
        inputs: all,
        now: now.into(),
    }
}

/// A delivery carrying [`TOKEN`] in `X-Buildkite-Token`.
fn delivery(body: &str, inputs: &[(&str, Value)]) -> HandleInput {
    request(
        body,
        &[("x-buildkite-token", TOKEN)],
        TOKEN,
        SENT_AT,
        inputs,
    )
}

/// A delivery signed as Buildkite signs it, at [`SENT`], checked at `now`.
fn signed(body: &str, now: &str) -> HandleInput {
    let signature = hmac_sha256_hex(TOKEN.as_bytes(), format!("{SENT}.{body}").as_bytes());
    let header = format!("timestamp={SENT},signature={signature}");
    request(body, &[("x-buildkite-signature", &header)], TOKEN, now, &[])
}

/// A delivery of `{"event":"ping"}` with the signature header `header`.
fn ping_signed(header: &str, now: &str) -> HandleInput {
    request(
        r#"{"event":"ping"}"#,
        &[("x-buildkite-signature", header)],
        TOKEN,
        now,
        &[],
    )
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
    assert_eq!(event.subject, "", "{event:?}");
    assert_eq!(event.faq, [], "{event:?}");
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

/// `body` as JSON: what an event's payload is.
fn parsed(body: &str) -> Value {
    serde_json::from_str(body).unwrap()
}

#[test]
fn hook_json_describes_this_hook() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}

#[test]
fn manifest_takes_a_required_secret_token() {
    let manifest = manifest();
    assert_eq!(manifest.name, "buildkite");
    let token = &manifest.inputs[0];
    assert_eq!(token.name, "token");
    assert!(token.secret && token.required);
}

#[test]
fn checks_a_signature_against_an_independent_vector() {
    let header = format!("timestamp={SENT},signature={VECTOR}");
    none(&handle(&ping_signed(&header, SENT_AT)));
    // Spaces around the parts and the keys, and a part with no `=`, as the
    // docs' Ruby example reads them; upper-case hex is hex.
    let spaced = format!(
        " timestamp = {SENT} , junk, signature = {} ",
        VECTOR.to_uppercase()
    );
    none(&handle(&ping_signed(&spaced, SENT_AT)));
    // A later part with the same key wins.
    let later = format!("signature=00,timestamp={SENT},signature={VECTOR}");
    none(&handle(&ping_signed(&later, SENT_AT)));
    let earlier = format!("timestamp={SENT},signature={VECTOR},signature=00");
    rejected(
        &handle(&ping_signed(&earlier, SENT_AT)),
        "X-Buildkite-Signature is not the HMAC of its timestamp and the body under the token",
    );
}

#[test]
fn a_signature_is_taken_within_five_minutes_either_way() {
    for now in [
        "2021-04-22T06:03:20Z",
        "2021-04-22T06:13:20Z",
        "2021-04-22T08:08:20+02:00",
    ] {
        none(&handle(&signed(PING, now)));
    }
    for now in ["2021-04-22T06:03:19Z", "2021-04-22T06:13:21Z"] {
        rejected(
            &handle(&signed(PING, now)),
            "the X-Buildkite-Signature timestamp is more than 5 minutes from now",
        );
    }
    rejected(
        &handle(&signed(PING, "")),
        "the host gave no time to check the X-Buildkite-Signature timestamp",
    );
}

#[test]
fn rejects_a_malformed_or_wrong_signature() {
    for (header, reason) in [
        (
            format!("signature={VECTOR}"),
            "X-Buildkite-Signature has no timestamp=",
        ),
        (
            format!("timestamp={SENT}"),
            "X-Buildkite-Signature has no signature=",
        ),
        (
            format!("timestamp=-{SENT},signature={VECTOR}"),
            "the X-Buildkite-Signature timestamp is not a Unix time",
        ),
        (
            format!("timestamp=1619071701,signature={VECTOR}"),
            "X-Buildkite-Signature is not the HMAC of its timestamp and the body under the token",
        ),
    ] {
        rejected(&handle(&ping_signed(&header, SENT_AT)), reason);
    }
    // The signature, not a token, is checked when both are sent.
    let header = format!("timestamp={SENT},signature=00");
    let input = request(
        r#"{"event":"ping"}"#,
        &[
            ("x-buildkite-signature", &header),
            ("x-buildkite-token", TOKEN),
        ],
        TOKEN,
        SENT_AT,
        &[],
    );
    rejected(
        &handle(&input),
        "X-Buildkite-Signature is not the HMAC of its timestamp and the body under the token",
    );
}

#[test]
fn checks_a_plain_token() {
    none(&handle(&delivery(PING, &[])));
    let wrong = request(PING, &[("x-buildkite-token", "other")], TOKEN, SENT_AT, &[]);
    rejected(
        &handle(&wrong),
        "X-Buildkite-Token is not the webhook's token",
    );
    let missing = request(PING, &[], TOKEN, SENT_AT, &[]);
    rejected(
        &handle(&missing),
        "neither X-Buildkite-Signature nor X-Buildkite-Token is set",
    );
    // No token set: nothing matches it, not even an empty header.
    let empty = request(PING, &[("x-buildkite-token", "")], "", SENT_AT, &[]);
    rejected(&handle(&empty), "no token is set");
}

#[test]
fn a_body_not_json_or_of_another_shape() {
    rejected(
        &handle(&delivery("event=ping", &[])),
        "the body is not JSON",
    );
    // Fields decoded only for their type count too.
    for body in [
        r#""text""#,
        r#"{"build": {"number": "two"}}"#,
        r#"{"pipeline": {"name": 1}}"#,
        r#"{"job": {"name": 1}}"#,
        r#"{"job": {"step_key": 1}}"#,
    ] {
        let output = handle(&delivery(body, &[]));
        assert!(output.accept && output.events.is_empty(), "{output:?}");
        assert_eq!(
            output.reason,
            "the body is not a Buildkite pipelines webhook"
        );
    }
}

// The payload is the webhook exactly as Buildkite sent it.
#[test]
fn a_build_that_passed() {
    let event = one(handle(&delivery(BUILD, &[])));
    assert_eq!(
        event,
        EventOut {
            name: "build.passed".into(),
            dedup_key: "build f62a1b4d-10f9-4790-bc1c-e2c3a0c80983 passed".into(),
            subject: String::new(),
            payload: parsed(BUILD),
            faq: Vec::new(),
        }
    );
}

#[test]
fn a_build_that_failed_signed() {
    let body = edit(BUILD, |v| v["build"]["state"] = json!("failed"));
    let event = one(handle(&signed(&body, SENT_AT)));
    assert_eq!(
        event,
        EventOut {
            name: "build.failed".into(),
            dedup_key: "build f62a1b4d-10f9-4790-bc1c-e2c3a0c80983 failed".into(),
            subject: String::new(),
            payload: parsed(&body),
            faq: Vec::new(),
        }
    );
}

#[test]
fn a_build_that_was_canceled() {
    // The docs' maximum-lifetime example.
    let body = edit(BUILD, |v| {
        v["build"]["state"] = json!("canceled");
        v["build"]["cancel_reason"] = json!("maximum_lifetime_reached");
    });
    let event = one(handle(&delivery(&body, &[])));
    assert_eq!(
        (event.name.as_str(), event.dedup_key.as_str()),
        (
            "build.canceled",
            "build f62a1b4d-10f9-4790-bc1c-e2c3a0c80983 canceled"
        )
    );
    assert_eq!(event.payload, parsed(&body));
}

#[test]
fn blocked_and_other_builds_fire_nothing() {
    let blocked = edit(BUILD, |v| v["build"]["blocked"] = json!(true));
    none(&handle(&delivery(&blocked, &[])));
    for state in ["running", "skipped", "not_run", "canceling"] {
        let body = edit(BUILD, |v| v["build"]["state"] = json!(state));
        none(&handle(&delivery(&body, &[])));
    }
    for event in ["build.failing", "build.running", "build.scheduled"] {
        let body = edit(BUILD, |v| v["event"] = json!(event));
        none(&handle(&delivery(&body, &[])));
    }
}

#[test]
fn pipelines_and_branches_narrow_every_event() {
    let failed = edit(JOB, |v| v["job"]["state"] = json!("failed"));
    for body in [BUILD, failed.as_str()] {
        let take = [
            ("pipelines", json!(["other", "great-*"])),
            ("branches", json!(["release/*", "main"])),
        ];
        one(handle(&delivery(body, &take)));
        none(&handle(&delivery(body, &[("pipelines", json!(["other"]))])));
        none(&handle(&delivery(
            body,
            &[("branches", json!(["release/*"]))],
        )));
    }
}

#[test]
fn a_job_that_failed() {
    let body = edit(JOB, |v| {
        v["job"]["state"] = json!("failed");
        v["job"]["exit_status"] = json!(1);
    });
    let event = one(handle(&delivery(&body, &[])));
    assert_eq!(
        event,
        EventOut {
            name: "job.failed".into(),
            dedup_key: "job b63254c0-3271-4a98-8270-7cfbd6c2f14e failed".into(),
            subject: String::new(),
            payload: parsed(&body),
            faq: Vec::new(),
        }
    );
}

#[test]
fn an_unnamed_job_that_timed_out_writes_job_failed() {
    let body = edit(JOB, |v| {
        v["job"]["state"] = json!("timed_out");
        v["job"]["exit_status"] = json!(null);
        v["job"]["name"] = json!(null);
    });
    let event = one(handle(&delivery(&body, &[])));
    assert_eq!(
        (event.name.as_str(), event.dedup_key.as_str()),
        (
            "job.failed",
            "job b63254c0-3271-4a98-8270-7cfbd6c2f14e timed_out"
        )
    );
}

#[test]
fn passed_soft_failed_or_missing_jobs_fire_nothing() {
    none(&handle(&delivery(JOB, &[])));
    let soft = edit(JOB, |v| {
        v["job"]["state"] = json!("failed");
        v["job"]["soft_failed"] = json!(true);
    });
    none(&handle(&delivery(&soft, &[])));
    let missing = edit(JOB, |v| v["job"] = json!(null));
    none(&handle(&delivery(&missing, &[])));
    let started = edit(JOB, |v| {
        v["event"] = json!("job.started");
        v["job"]["state"] = json!("failed");
    });
    none(&handle(&delivery(&started, &[])));
}
