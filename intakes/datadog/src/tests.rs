// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

use mesher_intake_sdk::Request;
use serde_json::{Map, json};

use super::*;

const TOKEN: &str = "t0ken";

/// The examples Datadog's documentation gives for the template's variables
/// (the query is the one of its `$CASE_CORRELATED_ALERTS` example; the
/// hostname has none, so it is the host of the `$ALERT_STATUS` example).
const EXAMPLES: [(&str, &str); 12] = [
    ("$ID", "1234567"),
    ("$ALERT_ID", "1234"),
    ("$ALERT_TRANSITION", "Triggered"),
    ("$ALERT_PRIORITY", "P1"),
    (
        "$ALERT_TITLE",
        "[Triggered on {host:ip-012345}] Host is Down",
    ),
    (
        "$ALERT_STATUS",
        "system.load.1 over host:my-host was > 0 at least once during the last 1m",
    ),
    (
        "$ALERT_SCOPE",
        "availability-zone:us-east-1a, role:computing-node",
    ),
    (
        "$ALERT_QUERY",
        "avg(last_5m):avg:kubernetes.memory.usage_pct{kube_deployment:rails-storefront-main} by {kube_cluster_name,pod_name} > 0.9",
    ),
    ("$EVENT_TYPE", "query_alert_monitor"),
    ("$HOSTNAME", "my-host"),
    ("$TAGS", "monitor, name:myService, role:computing-node"),
    (
        "$LINK",
        "https://app.datadoghq.com/event/jump_to?event_id=123456",
    ),
];

/// [`TEMPLATE`] as Datadog fills it in: the documented examples, with
/// `changes` over them.
fn filled(changes: &[(&str, &str)]) -> String {
    let mut body = TEMPLATE.to_owned();
    for (variable, example) in EXAMPLES {
        let value = changes
            .iter()
            .find(|(name, _)| *name == variable)
            .map_or(example, |(_, value)| value);
        body = body.replace(&format!("\"{variable}\""), &format!("\"{value}\""));
    }
    assert!(!body.contains('$'), "{body}");
    body
}

/// A delivery with the token `sent` to a registration with `inputs` (and
/// the token [`TOKEN`]).
fn delivery(sent: Option<&str>, body: impl AsRef<[u8]>, inputs: &Value) -> HandleInput {
    let mut all = Map::new();
    all.insert("token".into(), json!(TOKEN));
    all.extend(inputs.as_object().cloned().unwrap_or_default());
    HandleInput {
        abi_version: 1,
        registration_id: "r1".into(),
        request: Request {
            method: "POST".into(),
            path: "/".into(),
            headers: sent
                .map(|token| ("x-hook-token".to_owned(), vec![token.to_owned()]))
                .into_iter()
                .collect(),
            body: body.as_ref().to_vec(),
            ..Request::default()
        },
        inputs: all,
        now: String::new(),
    }
}

fn send(changes: &[(&str, &str)], inputs: &Value) -> Output {
    handle(&delivery(Some(TOKEN), filled(changes), inputs))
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

const NO_TOKEN: &str = "X-Hook-Token does not match the token";
const NOT_JSON: &str = "the body is not JSON: give the webhook the intake's payload";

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
            "abiVersion": 1, "name": "datadog", "version": "3.0.1", "icon": null,
            "description": "Monitor alerts: triggered, warning, recovered, no data. Checks the X-Hook-Token custom header.",
            "inputs": [
                {"name": "token", "label": "Token: the webhook's custom headers are {\"X-Hook-Token\": \"<token>\"}", "type": "string", "secret": true, "required": true},
                {"name": "priorities", "label": "Monitor priorities (empty is every monitor)", "placeholder": "P1, P2", "type": "array", "items": "string"},
                {"name": "tags", "label": "Tags, one of which the event must have (empty is every event)", "placeholder": "env:prod, team:payments", "type": "array", "items": "string"},
            ],
            "events": [
                {"name": "monitor.triggered", "description": "A monitor triggered"},
                {"name": "monitor.warning", "description": "A monitor went to warning"},
                {"name": "monitor.recovered", "description": "A monitor recovered"},
                {"name": "monitor.no_data", "description": "A monitor has no data"},
            ],
        })
    );
}

#[test]
fn the_readme_gives_the_template() {
    let lines = |text: &str| text.lines().map(str::trim).collect::<Vec<_>>().join("\n");
    let readme = lines(include_str!("../README.md"));
    assert!(readme.contains(&lines(TEMPLATE)));
    assert!(readme.contains(&format!("{{\"{TOKEN_HEADER}\": \"$MESHER_INTAKE_TOKEN\"}}")));
}

#[test]
fn the_icon_is_safe() {
    let svg = include_str!("../icon.svg");
    assert!(svg.starts_with("<svg xmlns=\"http://www.w3.org/2000/svg\""));
    for bad in ["<script", "href", "url(", "on"] {
        assert!(!svg.contains(&format!(" {bad}")), "{bad}");
    }
    assert!(!svg.contains("<script"));
}

#[test]
fn the_token_is_checked() {
    let body = filled(&[]);
    rejected(&handle(&delivery(None, &body, &json!({}))), NO_TOKEN);
    rejected(&handle(&delivery(Some(""), &body, &json!({}))), NO_TOKEN);
    rejected(
        &handle(&delivery(Some("t0ken "), &body, &json!({}))),
        NO_TOKEN,
    );
    rejected(
        &handle(&delivery(Some("T0KEN"), &body, &json!({}))),
        NO_TOKEN,
    );
    // An empty token never matches, not even an empty header.
    let mut input = delivery(Some(""), &body, &json!({}));
    input.inputs.insert("token".into(), json!(""));
    rejected(&handle(&input), NO_TOKEN);
    input.inputs.remove("token");
    rejected(&handle(&input), NO_TOKEN);
    // The token is checked before the body is read.
    rejected(&handle(&delivery(None, "nope", &json!({}))), NO_TOKEN);
}

#[test]
fn the_body_must_be_json() {
    rejected(&handle(&delivery(Some(TOKEN), "", &json!({}))), NOT_JSON);
    // What "Encode as form" sends.
    rejected(
        &handle(&delivery(Some(TOKEN), "id=1&alert_id=2", &json!({}))),
        NOT_JSON,
    );
    // A value with a quote, which Datadog does not escape, breaks the JSON.
    rejected(
        &send(&[("$ALERT_TITLE", "Host \"web\" is down")], &json!({})),
        NOT_JSON,
    );
}

// The payload is the body the template rendered, as Datadog sent it.
#[test]
fn a_triggered_monitor() {
    let body = filled(&[]);
    let event = one(handle(&delivery(Some(TOKEN), &body, &json!({}))));
    assert_eq!(
        event,
        EventOut {
            name: "monitor.triggered".into(),
            dedup_key: "1234567".into(),
            payload: serde_json::from_str(&body).unwrap(),
        }
    );
}

#[test]
fn each_transition_has_its_event() {
    for (transition, name) in [
        ("Triggered", "monitor.triggered"),
        ("Re-Triggered", "monitor.triggered"),
        ("Warn", "monitor.warning"),
        ("Re-Warn", "monitor.warning"),
        ("Recovered", "monitor.recovered"),
        ("No Data", "monitor.no_data"),
        ("Re-No Data", "monitor.no_data"),
    ] {
        let event = one(send(&[("$ALERT_TRANSITION", transition)], &json!({})));
        assert_eq!(event.name, name, "{transition}");
    }
}

#[test]
fn other_transitions_write_nothing() {
    for transition in ["Renotify", "", "Re-", "triggered", "Re-Renotify"] {
        none(&send(&[("$ALERT_TRANSITION", transition)], &json!({})));
    }
    // A body that is JSON but not the template.
    none(&handle(&delivery(Some(TOKEN), "[]", &json!({}))));
    none(&handle(&delivery(Some(TOKEN), "{}", &json!({}))));
}

#[test]
fn a_bare_body_is_named_by_its_transition() {
    let body = json!({"transition": "Recovered"});
    let event = one(handle(&delivery(Some(TOKEN), body.to_string(), &json!({}))));
    assert_eq!(
        event,
        EventOut {
            name: "monitor.recovered".into(),
            dedup_key: String::new(),
            payload: body,
        }
    );
}

#[test]
fn numbers_are_read_as_text_and_other_values_as_empty() {
    // An id written without quotes in the template is a number.
    let body = json!({
        "id": 1_234_567, "alert_id": 1234, "transition": " Warn ",
        "priority": null, "title": ["x"], "link": {"a": 1},
    });
    let event = one(handle(&delivery(Some(TOKEN), body.to_string(), &json!({}))));
    assert_eq!(event.name, "monitor.warning");
    assert_eq!(event.dedup_key, "1234567");
    assert_eq!(event.payload, body);
}

#[test]
fn priorities_narrow_the_monitors() {
    let p1 = json!({"priorities": ["P1", "P2"]});
    one(send(&[], &p1));
    one(send(&[("$ALERT_PRIORITY", "P2")], &p1));
    none(&send(&[("$ALERT_PRIORITY", "P3")], &p1));
    // A monitor without a priority is not one of them.
    none(&send(&[("$ALERT_PRIORITY", "")], &p1));
    // In any case, with spaces around.
    one(send(&[], &json!({"priorities": [" p1 "]})));
    // Empty is every monitor; an item that is not text is left out.
    one(send(&[("$ALERT_PRIORITY", "")], &json!({"priorities": []})));
    one(send(
        &[("$ALERT_PRIORITY", "P5")],
        &json!({"priorities": 1}),
    ));
    none(&send(
        &[("$ALERT_PRIORITY", "P5")],
        &json!({"priorities": [1, "P1"]}),
    ));
}

#[test]
fn tags_narrow_the_events() {
    let prod = json!({"tags": ["env:prod", " role:computing-node "]});
    one(send(&[], &prod));
    one(send(&[("$TAGS", "env:prod,team:web")], &prod));
    none(&send(&[("$TAGS", "env:staging, role:db")], &prod));
    none(&send(&[("$TAGS", "")], &prod));
    // A tag matches whole, in its case.
    none(&send(
        &[("$TAGS", "env:production, ROLE:computing-node")],
        &prod,
    ));
    one(send(&[("$TAGS", "")], &json!({"tags": []})));
    // Both filters must pass.
    none(&send(
        &[],
        &json!({"tags": ["env:prod", "role:computing-node"], "priorities": ["P2"]}),
    ));
}

#[test]
fn hook_json_describes_this_intake() {
    hook_file::assert_matches(&manifest(), env!("CARGO_MANIFEST_DIR"));
}

#[test]
fn hook_json_setup_shows_exactly_the_payload_template() {
    assert_eq!(
        hook_file::setup_templates(env!("CARGO_MANIFEST_DIR")),
        [TEMPLATE]
    );
}

// The recorded requests of `tests/fixtures`, which workflows copy (see the
// README there): each body as its file's exact bytes, with the headers and
// the registration's inputs `requests.json` gives it.

const REQUESTS: &str = include_str!("../tests/fixtures/requests.json");
const RECORDED_MONITOR_TRIGGERED: &str = include_str!("../tests/fixtures/monitor.triggered.json");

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
        "monitor.triggered.json",
        RECORDED_MONITOR_TRIGGERED,
        "monitor.triggered",
        "1234567",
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
