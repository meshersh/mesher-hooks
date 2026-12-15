// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

use mesher_hook_sdk::{Request, hmac_sha256_hex};
use serde_json::{Map, json};

use super::*;

const SECRET: &str = "secret";

/// The example notification of Grafana's docs ("Default JSON payload"):
/// two firing alerts.
const FIRING: &str = include_str!("../testdata/firing.json");

/// The HMAC-SHA256 of [`FIRING`] under [`SECRET`], as `openssl dgst -sha256
/// -hmac secret` gives it.
const FIRING_SIGNED: &str = "08cd6166add92efae3f7fbab2fd104914878c4d76affcac57ee362723999cfa1";

/// The same, with the timestamp [`STAMP`]: of `1765209600:` and [`FIRING`].
const FIRING_STAMPED: &str = "d3d554f62f2255d4ffc0c5f5c534206675782eddc42139224632358b001f71f3";

const STAMP: &str = "1765209600";
const NOW: &str = "2025-12-08T16:00:00Z";

/// A request with `headers` and `body` to a registration with `inputs` (and
/// the secret [`SECRET`]), at [`NOW`].
fn delivery(headers: &[(&str, &str)], body: impl AsRef<[u8]>, inputs: &Value) -> HandleInput {
    let mut all = Map::new();
    all.insert("secret".into(), json!(SECRET));
    all.extend(inputs.as_object().cloned().unwrap_or_default());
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
            body: body.as_ref().to_vec(),
            ..Request::default()
        },
        inputs: all,
        now: NOW.into(),
    }
}

/// `body` signed with [`SECRET`] in the default header, no timestamp.
fn send(body: &str, inputs: &Value) -> Output {
    let signature = hmac_sha256_hex(SECRET.as_bytes(), body.as_bytes());
    handle(&delivery(&[(SIGNATURE_HEADER, &signature)], body, inputs))
}

/// A notification of `alerts`.
fn notification(alerts: &Value) -> String {
    json!({"receiver": "", "alerts": alerts}).to_string()
}

/// The events of an accepted request, which the manifest must declare.
fn events(output: Output) -> Vec<EventOut> {
    assert!(output.accept, "{output:?}");
    assert_eq!(output.reason, "");
    for event in &output.events {
        assert!(
            manifest().events.iter().any(|e| e.name == event.name),
            "{} is not in the manifest",
            event.name
        );
    }
    output.events
}

fn none(output: Output) {
    assert_eq!(events(output), []);
}

fn rejected(output: &Output, reason: &str) {
    assert!(!output.accept);
    assert_eq!(output.reason, reason);
    assert_eq!(output.events, []);
}

/// `body` with its `alerts` cut down to the one at `index`.
fn with_alert(body: &str, index: usize) -> Value {
    let mut body: Value = serde_json::from_str(body).unwrap();
    let alert = body["alerts"][index].take();
    body["alerts"] = json!([alert]);
    body
}

const MISMATCH: &str = "X-Grafana-Alerting-Signature does not match the secret";

#[test]
fn declares_its_inputs_and_events() {
    let manifest = manifest();
    assert_eq!(manifest.name, "grafana");
    assert!(manifest.icon.starts_with("data:image/svg+xml;base64,"));
    let inputs: Vec<_> = manifest
        .inputs
        .iter()
        .map(|i| (i.name.as_str(), i.secret, i.required))
        .collect();
    assert_eq!(
        inputs,
        [
            ("secret", true, true),
            ("signatureHeader", false, false),
            ("timestampHeader", false, false),
            ("labels", false, false),
        ]
    );
    let events: Vec<_> = manifest.events.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(events, ["alert.firing", "alert.resolved"]);
}

// Each event's payload is the notification as Grafana sent it, with
// `alerts` cut down to that event's alert.
#[test]
fn the_docs_example_writes_an_event_per_alert() {
    let output = handle(&delivery(
        &[(SIGNATURE_HEADER, FIRING_SIGNED)],
        FIRING,
        &json!({}),
    ));
    assert_eq!(
        events(output),
        [
            EventOut {
                name: "alert.firing".into(),
                dedup_key: "c6eadffa33fcdf37/firing/2021-10-12T09:51:03.157076+02:00".into(),
                subject: "Grafana: High memory usage is firing".into(),
                payload: with_alert(FIRING, 0),
                faq: Vec::new(),
            },
            EventOut {
                name: "alert.firing".into(),
                dedup_key: "bc97ff14869b13e3/firing/2021-10-12T09:56:03.157076+02:00".into(),
                subject: "Grafana: High CPU usage is firing".into(),
                payload: with_alert(FIRING, 1),
                faq: Vec::new(),
            },
        ]
    );
}

#[test]
fn a_resolved_alert() {
    let body = FIRING.replace("\"firing\"", "\"resolved\"");
    let [memory, _] = <[EventOut; 2]>::try_from(events(send(&body, &json!({})))).unwrap();
    assert_eq!(memory.name, "alert.resolved");
    assert_eq!(memory.subject, "Grafana: High memory usage was resolved");
    assert_eq!(
        memory.dedup_key,
        "c6eadffa33fcdf37/resolved/2021-10-12T09:51:03.157076+02:00"
    );
    assert_eq!(memory.payload, with_alert(&body, 0));
}

#[test]
fn a_bare_alert_is_named_by_its_status() {
    for labels in [json!({"team": 1}), json!({"alertname": ""})] {
        let body = notification(&json!([{"status": "firing", "labels": labels}]));
        assert_eq!(
            events(send(&body, &json!({}))),
            [EventOut {
                name: "alert.firing".into(),
                dedup_key: String::new(),
                subject: "Grafana alert is firing".into(),
                payload: serde_json::from_str(&body).unwrap(),
                faq: Vec::new(),
            }]
        );
    }
}

#[test]
fn other_statuses_and_shapes_write_nothing() {
    none(send(
        &notification(&json!([{"status": "pending"}, {}, 1])),
        &json!({}),
    ));
    none(send("{}", &json!({})));
    none(send("[]", &json!({})));
    none(send(r#"{"alerts": {"status": "firing"}}"#, &json!({})));
}

#[test]
fn labels_narrow_the_alerts() {
    let names = |labels: Value| {
        events(send(FIRING, &json!({ "labels": labels })))
            .into_iter()
            .map(|event| event.subject)
            .collect::<Vec<_>>()
    };
    let both = [
        "Grafana: High memory usage is firing",
        "Grafana: High CPU usage is firing",
    ];
    assert_eq!(names(json!([])), both);
    assert_eq!(names(json!(["team=blue"])), both);
    assert_eq!(names(json!(["zone"])), both);
    assert_eq!(names(json!(["", " = x"])), both);
    assert_eq!(
        names(json!([" zone = eu-1 ", "team=blue"])),
        ["Grafana: High CPU usage is firing"]
    );
    assert_eq!(names(json!(["team=red"])), Vec::<String>::new());
    assert_eq!(names(json!(["severity"])), Vec::<String>::new());
}

#[test]
fn the_signature_is_checked() {
    let inputs = json!({});
    rejected(
        &handle(&delivery(&[], FIRING, &inputs)),
        "X-Grafana-Alerting-Signature is missing: set the webhook's HMAC Signature in Grafana",
    );
    rejected(
        &handle(&delivery(&[(SIGNATURE_HEADER, "00")], FIRING, &inputs)),
        MISMATCH,
    );
    rejected(
        &handle(&delivery(
            &[(SIGNATURE_HEADER, FIRING_SIGNED)],
            format!("{FIRING} "),
            &inputs,
        )),
        MISMATCH,
    );
    rejected(
        &handle(&delivery(
            &[(SIGNATURE_HEADER, FIRING_SIGNED)],
            FIRING,
            &json!({"secret": "other"}),
        )),
        MISMATCH,
    );
    rejected(
        &handle(&delivery(
            &[(SIGNATURE_HEADER, FIRING_SIGNED)],
            FIRING,
            &json!({"secret": ""}),
        )),
        MISMATCH,
    );
    // Hex in any case.
    let upper = FIRING_SIGNED.to_ascii_uppercase();
    assert_eq!(
        events(handle(&delivery(
            &[(SIGNATURE_HEADER, &upper)],
            FIRING,
            &inputs
        )))
        .len(),
        2
    );
}

#[test]
fn the_signature_header_can_be_set() {
    let inputs = json!({"signatureHeader": " X-Signature "});
    assert_eq!(
        events(handle(&delivery(
            &[("X-Signature", FIRING_SIGNED)],
            FIRING,
            &inputs
        )))
        .len(),
        2
    );
    rejected(
        &handle(&delivery(
            &[(SIGNATURE_HEADER, FIRING_SIGNED)],
            FIRING,
            &inputs,
        )),
        "X-Signature is missing: set the webhook's HMAC Signature in Grafana",
    );
    // An empty one is the default.
    let inputs = json!({"signatureHeader": " ", "timestampHeader": ""});
    assert_eq!(
        events(handle(&delivery(
            &[(SIGNATURE_HEADER, FIRING_SIGNED)],
            FIRING,
            &inputs
        )))
        .len(),
        2
    );
}

#[test]
fn a_timestamp_is_signed_and_recent() {
    let inputs = json!({"timestampHeader": TIMESTAMP_HEADER});
    let stamped = |stamp: &str, signature: &str, now: &str| {
        let mut input = delivery(
            &[(SIGNATURE_HEADER, signature), (TIMESTAMP_HEADER, stamp)],
            FIRING,
            &inputs,
        );
        now.clone_into(&mut input.now);
        handle(&input)
    };
    assert_eq!(events(stamped(STAMP, FIRING_STAMPED, NOW)).len(), 2);
    assert_eq!(
        events(stamped(STAMP, FIRING_STAMPED, "2025-12-08T16:05:00Z")).len(),
        2
    );
    assert_eq!(
        events(stamped(STAMP, FIRING_STAMPED, "2025-12-08T15:55:00Z")).len(),
        2
    );
    let stale = "X-Grafana-Alerting-Timestamp is not a Unix time within 300 seconds of now";
    rejected(
        &stamped(STAMP, FIRING_STAMPED, "2025-12-08T16:05:01Z"),
        stale,
    );
    rejected(
        &stamped(STAMP, FIRING_STAMPED, "2025-12-08T15:54:59Z"),
        stale,
    );
    rejected(
        &stamped(STAMP, FIRING_STAMPED, ""),
        "no time to check X-Grafana-Alerting-Timestamp against",
    );
    // The body's signature alone is not enough, nor another time's.
    rejected(&stamped(STAMP, FIRING_SIGNED, NOW), MISMATCH);
    rejected(&stamped("1765209601", FIRING_STAMPED, NOW), MISMATCH);
    // A stamp that is not a Unix time, signed all the same.
    let odd = "-1765209600";
    let signature = hmac_sha256_hex(SECRET.as_bytes(), format!("{odd}:{FIRING}").as_bytes());
    rejected(&stamped(odd, &signature, NOW), stale);
    rejected(
        &handle(&delivery(
            &[(SIGNATURE_HEADER, FIRING_STAMPED)],
            FIRING,
            &inputs,
        )),
        "X-Grafana-Alerting-Timestamp is missing",
    );
}

#[test]
fn a_body_that_is_not_json_is_refused() {
    rejected(
        &send("alert!", &json!({})),
        "the body is not JSON: leave the webhook's Custom Payload empty",
    );
}

#[test]
fn hook_json_describes_this_hook() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}
