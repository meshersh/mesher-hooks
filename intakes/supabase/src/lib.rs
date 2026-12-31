// Copyright 2026 Contextual, Inc. https://mesher.sh
// This notice may not be modified or removed.
// SPDX-License-Identifier: Apache-2.0

//! The Supabase intake: for a Supabase Platform Webhooks endpoint, which
//! Supabase calls when something happens in an organization or one of its
//! projects. Every delivery is signed as the Standard Webhooks specification
//! says ([`auth`]): the endpoint is given a signing secret, the same as the
//! registration's `secret`, and the intake takes a request only when its
//! `webhook-signature` is right and its `webhook-timestamp` recent.
//!
//! Of Supabase's webhooks, Platform Webhooks are the ones a developer agent
//! routes: they say when a project pauses, restores, turns unhealthy or
//! recovers, when a preview branch comes or goes, and when a secret leaks.
//! (Database Webhooks send a table's own rows and are not signed: a header
//! the user adds is all there is, which the `generic` intake takes. Auth Hooks
//! are calls Supabase waits on for an answer, not events.)
//!
//! It writes one event for these. The event's payload is the delivery exactly
//! as Supabase sent it (the envelope with its `payload`), for the routes'
//! tools and workflows to read; the intake only names the event and gives it
//! the body's `id` (the same across Supabase's retries, its documented
//! deduplication key) as the dedup key. A test event (`is_test` true in its
//! payload) is written as any other.
//! `project.recovered` is a status change straight from one of [`UNHEALTHY`]
//! to `ACTIVE_HEALTHY`: a delivery names only the status before, so a
//! recovery through another status (a retried restore goes `RESTORE_FAILED`,
//! `RESTORING`, `ACTIVE_HEALTHY`) is not told from a normal restore.
//! A registration may watch some projects only; organization events, which
//! name no project, pass that filter. Any other event type, and a version
//! of these other than `v1`, is accepted and writes nothing.
//!
//! Supabase's documentation:
//! - <https://supabase.com/docs/guides/platform/webhooks>: endpoints (the
//!   Management API calls that create one, `url`, `event_types`,
//!   `signing_secret`), the envelope (`id`, `type`, `timestamp`, `payload`
//!   with `organization_slug` and `project_ref`), versioning, signature
//!   verification (`webhook-id`, `webhook-timestamp`, `webhook-signature`),
//!   test events, retries and idempotency.
//! - <https://supabase.com/docs/guides/platform/webhooks/events>: every event
//!   type and its payload (`actor`, `is_test`, `reason`, `previous_status`,
//!   `current_status` and their values, `branch`, `secret`, `member`).

mod auth;

use mesher_intake_sdk::{EventOut, HandleInput, Input, InputType, Manifest, Output, svg_icon};
use serde_json::Value;

/// The statuses of `v1.project.status.changed` that say a project is in
/// trouble.
pub const UNHEALTHY: [&str; 4] = [
    "ACTIVE_UNHEALTHY",
    "RESTORE_FAILED",
    "PAUSE_FAILED",
    "INIT_FAILED",
];

/// The status of a project running normally.
pub const HEALTHY: &str = "ACTIVE_HEALTHY";

/// What the intake is.
#[must_use]
pub fn manifest() -> Manifest {
    Manifest::new("supabase", env!("CARGO_PKG_VERSION"))
        .description(
            "Projects paused, restored, unhealthy and recovered, preview branches created and \
             removed, leaked secrets. Checks webhook-signature (Standard Webhooks).",
        )
        .icon(svg_icon(include_str!("../icon.svg")))
        .input(
            Input::string(
                "secret",
                "Signing secret: the endpoint's signing_secret (8 to 64 characters, plain or whsec_ and base64)",
            )
            .secret()
            .required(),
        )
        .input(
            Input::array(
                "projects",
                "Project refs (empty is every project; organization events always pass)",
                InputType::String,
            )
            .placeholder("abcdefghijklmnoprstu"),
        )
        .event("project.paused", "A project was paused")
        .event("project.restored", "A paused project was restored")
        .event(
            "project.unhealthy",
            "A project turned unhealthy, or failed to start, pause or restore",
        )
        .event(
            "project.recovered",
            "A project went straight from unhealthy or a failed status back to healthy",
        )
        .event("branch.created", "A preview branch was created")
        .event("branch.removed", "A preview branch was deleted")
        .event(
            "secret.leaked",
            "A secret API key or personal access token was found leaked and revoked",
        )
}

/// What becomes of one request.
#[must_use]
pub fn handle(input: &HandleInput) -> Output {
    let secret = input.input_str("secret").unwrap_or_default();
    if let Err(why) = auth::check(secret, &input.request, &input.now) {
        return Output::reject(why);
    }
    let Ok(body) = serde_json::from_slice::<Value>(&input.request.body) else {
        return Output::reject("the body is not JSON");
    };
    let delivery = Delivery::read(&body);
    let projects = input.input_strs("projects");
    if !(projects.is_empty()
        || delivery.project.is_empty()
        || projects.iter().any(|want| want.trim() == delivery.project))
    {
        return Output::accept(Vec::new());
    }
    let Some(name) = delivery.event() else {
        return Output::accept(Vec::new());
    };
    let id = if delivery.id.is_empty() {
        input
            .request
            .header("webhook-id")
            .unwrap_or_default()
            .to_owned()
    } else {
        delivery.id
    };
    Output::accept(vec![EventOut::new(name, body).dedup_key(id)])
}

/// The field at `path` in `value` as text: a string trimmed, a number or a
/// boolean written out; anything else is empty.
fn text(value: &Value, path: &[&str]) -> String {
    match path.iter().try_fold(value, |value, key| value.get(key)) {
        Some(Value::String(text)) => text.trim().to_owned(),
        Some(value @ (Value::Number(_) | Value::Bool(_))) => value.to_string(),
        _ => String::new(),
    }
}

/// What a delivery says.
#[derive(Debug)]
struct Delivery<'a> {
    id: String,
    kind: String,
    project: String,
    payload: &'a Value,
}

impl<'a> Delivery<'a> {
    fn read(body: &'a Value) -> Self {
        let payload = body.get("payload").unwrap_or(&Value::Null);
        Self {
            id: text(body, &["id"]),
            kind: text(body, &["type"]),
            project: text(payload, &["project_ref"]),
            payload,
        }
    }

    /// The field at `path` of the payload as text.
    fn field(&self, path: &[&str]) -> String {
        text(self.payload, path)
    }

    /// The name of the event this delivery writes, if any.
    fn event(&self) -> Option<&'static str> {
        let previous = self.field(&["previous_status"]);
        let current = self.field(&["current_status"]);
        let name = match self.kind.as_str() {
            "v1.project.paused" => "project.paused",
            "v1.project.restored" => "project.restored",
            "v1.project.status.changed" if UNHEALTHY.contains(&current.as_str()) => {
                "project.unhealthy"
            }
            "v1.project.status.changed"
                if current == HEALTHY && UNHEALTHY.contains(&previous.as_str()) =>
            {
                "project.recovered"
            }
            "v1.project.branch.created" => "branch.created",
            "v1.project.branch.removed" => "branch.removed",
            "v1.project.secrets.leaked" | "v1.organization.secrets.leaked" => "secret.leaked",
            _ => return None,
        };
        Some(name)
    }
}

#[cfg(test)]
mod tests;
