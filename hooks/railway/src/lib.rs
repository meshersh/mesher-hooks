// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Railway hook: for a project webhook of Railway, the URL a project's
//! Settings › Webhooks posts to when a deployment's status changes or an
//! alert is triggered, in every environment of the project.
//!
//! Railway does not sign its webhooks: its docs say the payloads are "not
//! cryptographically signed" and that a receiver proves the sender with a
//! custom header holding a secret, such as `Authorization: Bearer <token>`.
//! A webhook sends its custom headers with every delivery and with **Test
//! Webhook**, and their values are stored encrypted and never shown again.
//! So the webhook carries the registration's token in that header, and the
//! hook takes a request only when the header holds it. That is all the hook
//! can check: that the sender knows the token. Nothing ties the body to
//! Railway, there is no timestamp to bound a replay, and the delivery has no
//! id.
//!
//! The body names its event in `type`: `Deployment.failed` and
//! `Automation.failed` in the docs' words, the other boxes of the webhook's
//! **Event Types** only as the form shows them ("Deployment Crashed",
//! "Deployment Oom Killed", "`VolumeAlert` Triggered", "Monitor Triggered").
//! The hook folds `type` and those names the same way (letters and digits,
//! lower case) and so never relies on a spelling the docs do not give. The
//! events it writes:
//! - `Deployment.failed` → `deploy.failed` (a build or deploy error)
//! - Deployment Crashed → `deploy.crashed`
//! - Deployment Oom Killed → `deploy.oom_killed`
//! - `VolumeAlert` Triggered → `volume.alert_triggered`
//! - Monitor Triggered → `monitor.triggered`
//! - `Automation.failed` → `automation.failed`
//!
//! Every other type (the other deployment statuses, `Automation.reported`)
//! is accepted and writes nothing. The event's payload is the webhook
//! exactly as Railway sent it, for the routes' tools and workflows to read;
//! the hook only names the event and gives it a subject (what happened, to
//! which service and environment, in which project). Railway retries a
//! failed delivery up to 3 times; the dedup key is the event, its
//! deployment (else service, else project), its `timestamp` and, for an
//! alert or automation, a digest of its `details`, so a retry writes nothing
//! new, a later crash of the same deployment still does, and so does a
//! second alert of the same service at the same time. A registration may
//! watch only some environments and services, by name or id.
//!
//! Railway's documentation:
//! - <https://docs.railway.com/observability/webhooks.md>: setting a webhook
//!   up, the platform events, the payload and its example, delivery and
//!   retries, "Verifying the sender", custom headers, the form's Event Types
//!   (its image <https://res.cloudinary.com/railway/image/upload/v1763768800/new-webhooks_lhw6p2.png>)
//! - <https://docs.railway.com/guides/alerts-crashes-failed-deploys.md>: the
//!   payload's `type` and `resource`, a second example, and a receiver that
//!   alerts on types ending in `failed` or `crashed`
//! - <https://docs.railway.com/deployments/reference.md>: the deployment
//!   states (`Failed`, `Crashed`, ...)
//! - <https://docs.railway.com/deployments/deployment-actions.md>: a crashed
//!   deployment is restarted up to 10 times, then becomes `Crashed` and
//!   "notifying webhooks & emails are sent"

use mesher_hook_sdk::{EventOut, HandleInput, Input, InputType, Manifest, Output, equal, svg_icon};
use serde_json::Value;
use std::fmt::Write as _;

/// What the hook writes: the folded Railway `type` (letters and digits,
/// lower case), the event's name, its description, and what the subject
/// says happened.
const EVENTS: [(&str, &str, &str, &str); 6] = [
    (
        "deploymentfailed",
        "deploy.failed",
        "A deployment failed: its build or deploy errored",
        "deployment failed",
    ),
    (
        "deploymentcrashed",
        "deploy.crashed",
        "A running deployment crashed",
        "deployment crashed",
    ),
    (
        "deploymentoomkilled",
        "deploy.oom_killed",
        "A deployment was killed for running out of memory",
        "deployment out of memory",
    ),
    (
        "volumealerttriggered",
        "volume.alert_triggered",
        "A volume is approaching capacity",
        "volume alert",
    ),
    (
        "monitortriggered",
        "monitor.triggered",
        "A resource usage monitor crossed its threshold",
        "monitor triggered",
    ),
    (
        "automationfailed",
        "automation.failed",
        "An automation run failed",
        "automation failed",
    ),
];

/// What the hook is.
#[must_use]
pub fn manifest() -> Manifest {
    let manifest = Manifest::new("railway", env!("CARGO_PKG_VERSION"))
        .description(
            "Railway: deployments failed, crashed or out of memory, volume and monitor alerts, \
             automation runs failed. Checks an Authorization bearer token custom header \
             (Railway does not sign webhooks).",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string(
                "token",
                "Token: the webhook's custom header Authorization, sent as \"Bearer <token>\" \
                 (Railway does not sign webhooks: this header is the only proof of the sender)",
            )
            .secret()
            .required(),
        )
        .input(
            Input::array(
                "environments",
                "Environment names or IDs (empty is every environment)",
                InputType::String,
            )
            .placeholder("production"),
        )
        .input(
            Input::array(
                "services",
                "Service names or IDs (empty is every service)",
                InputType::String,
            )
            .placeholder("api"),
        );
    EVENTS
        .iter()
        .fold(manifest, |manifest, (_, name, description, _)| {
            manifest.event(*name, *description)
        })
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let token = input.input_str("token").unwrap_or_default();
    let sent = input
        .request
        .header("Authorization")
        .and_then(|value| value.strip_prefix("Bearer "))
        .unwrap_or_default();
    if token.is_empty() || !equal(token.as_bytes(), sent.as_bytes()) {
        return Output::reject(
            "Authorization is not \"Bearer <token>\" with the token: add it as a custom header \
             of the Railway webhook",
        );
    }
    let Ok(body) = serde_json::from_slice::<Value>(&input.request.body) else {
        return Output::reject("the body is not JSON");
    };
    let kind = fold(&text(&body, &["type"]));
    let Some((_, name, _, what)) = EVENTS.iter().find(|(folded, ..)| *folded == kind) else {
        // Another type, or a body that names none.
        return Output::accept(Vec::new());
    };
    let notice = Notice::read(&body);
    if !notice.environment.picked(&input.input_strs("environments"))
        || !notice.service.picked(&input.input_strs("services"))
    {
        return Output::accept(Vec::new());
    }
    let (subject, key) = notice.event(name, what);
    let event = EventOut::new(*name, body).subject(&subject);
    Output::accept(vec![match key {
        Some(key) => event.dedup_key(key),
        None => event,
    }])
}

/// The 64-bit FNV-1a digest of `text`: short, and the same for the same
/// text (`details` is written with its keys sorted).
fn digest(text: &str) -> u64 {
    text.bytes().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

/// `kind` as the hook compares it: its ASCII letters and digits, lower case.
fn fold(kind: &str) -> String {
    kind.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// The string at `path` in `value`, trimmed; empty when it is missing or not
/// a string.
fn text(value: &Value, path: &[&str]) -> String {
    path.iter()
        .try_fold(value, |value, key| value.get(key))
        .and_then(Value::as_str)
        .map_or_else(String::new, |value| value.trim().to_owned())
}

/// A resource of the body's `resource`: its name and id.
#[derive(Debug, Default)]
struct Named {
    name: String,
    id: String,
}

impl Named {
    fn read(body: &Value, kind: &str) -> Self {
        Self {
            name: text(body, &["resource", kind, "name"]),
            id: text(body, &["resource", kind, "id"]),
        }
    }

    /// The name, else the id.
    fn called(&self) -> &str {
        if self.name.is_empty() {
            &self.id
        } else {
            &self.name
        }
    }

    /// Whether `wanted` (names or ids) takes it; none takes every one.
    fn picked(&self, wanted: &[&str]) -> bool {
        wanted.is_empty()
            || wanted.iter().any(|want| {
                let want = want.trim();
                !want.is_empty() && (want == self.name || want == self.id)
            })
    }
}

/// What the hook reads of a webhook body.
#[derive(Debug)]
struct Notice<'a> {
    project: Named,
    environment: Named,
    service: Named,
    deployment: String,
    details: Option<&'a Value>,
    timestamp: String,
}

impl<'a> Notice<'a> {
    fn read(body: &'a Value) -> Self {
        Self {
            project: Named::read(body, "project"),
            environment: Named::read(body, "environment"),
            service: Named::read(body, "service"),
            deployment: text(body, &["resource", "deployment", "id"]),
            details: body.get("details"),
            timestamp: text(body, &["timestamp"]),
        }
    }

    /// The subject and dedup key of the event `name`, saying `what`
    /// happened; no key when the body names neither what it is about nor
    /// when.
    fn event(&self, name: &str, what: &str) -> (String, Option<String>) {
        let deploy = name.starts_with("deploy.");
        // A deployment's `details.id` is its id when `resource` names none.
        let deployment = match (self.deployment.as_str(), self.details) {
            ("", Some(details)) if deploy => text(details, &["id"]),
            _ => self.deployment.clone(),
        };
        let place = match (self.service.called(), self.environment.called()) {
            ("", "") => String::new(),
            (service, "") => service.to_owned(),
            ("", env) => env.to_owned(),
            (service, env) => format!("{service} ({env})"),
        };
        let mut subject = format!("Railway: {what}");
        if !place.is_empty() {
            subject.extend([" for ", place.as_str()]);
        }
        let project = self.project.called();
        if !project.is_empty() {
            subject.extend([" in ", project]);
        }
        let about = [
            deployment.as_str(),
            &self.service.id,
            &self.environment.id,
            &self.project.id,
        ]
        .into_iter()
        .find(|id| !id.is_empty());
        let key = about.filter(|_| !self.timestamp.is_empty()).map(|about| {
            let mut key = format!("{name}/{about}/{}", self.timestamp);
            // Two alerts of one resource at one time (a CPU and a RAM
            // monitor, two automations) differ only in `details`: its
            // digest tells them apart, and a retry, which repeats the
            // body, repeats it.
            if let Some(details @ Value::Object(fields)) = self.details
                && !deploy
                && !fields.is_empty()
            {
                let _ = write!(key, "/{:016x}", digest(&details.to_string()));
            }
            key
        });
        (subject, key)
    }
}

#[cfg(test)]
mod tests;
